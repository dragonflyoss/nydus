//! Tests for the [`nydus_core::NydusCore`] public API: fixture images are
//! built through the nydus-core build helpers and served back through
//! `NydusCore`.

#![allow(clippy::type_complexity)]

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crc32c::crc32c_append;
use nydus::build::{build_image, build_image_from_tar_layer, BuildImageOptions, Image};
use nydus_config::Config;
use nydus_core::build::blob_chunk::{BlobLayout, BlobWriter};
use nydus_core::build::bootstrap::{BootstrapBuilder, FLATTENED_BLOB_ALIGNMENT};
use nydus_core::build::inode::{build_tree, resolve_chunk_addrs, set_root_prefetch_blobs_xattr};
use nydus_core::ErofsReader;
use nydus_core::{
    BlobId, CreateFileOptions, Extent, FileType, IncrementalWriter, IncrementalWriterOptions,
    NydusCore,
};
use nydus_error::Error;
use nydus_format::blob::{BlobMetadataCompressor, BlobMetadataDigester};
use nydus_format::erofs::ErofsDeviceSlot;
use nydus_format::erofs::{EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE};
use nydus_storage::io::pread_exact;
use nydus_test_utils::blob::FullBlob;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::symlink;
use tempfile::tempdir;

/// Fixture geometry, pinned so the layouts asserted below do not move with
/// the CLI defaults: 1 MiB chunks, medium chunks of at least 64 KiB standing
/// alone.
const FIXTURE_CHUNK_SIZE: u32 = 1 << 20;
const FIXTURE_CHUNK_GROUP_THRESHOLD: u32 = 64 * 1024;

/// Build a minimal single-blob nydus image (blob dir + bootstrap +
/// config) and return (bootstrap, config, data blob id, expected file bytes).
fn build_test_image(
    root: &Path,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    build_test_image_with_layout(root, false)
}

fn build_duplicate_corpus_test_image(
    root: &Path,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    build_test_image_full(root, false, true, false)
}

fn build_small_files_test_image(
    root: &Path,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    build_test_image_full(root, true, true, true)
}

fn build_flattened_test_image(
    root: &Path,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    build_test_image_with_layout(root, true)
}

fn build_test_image_with_layout(
    root: &Path,
    flattened: bool,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    build_test_image_full(root, flattened, false, false)
}

fn build_test_image_full(
    root: &Path,
    flattened: bool,
    dedup_corpus: bool,
    small_files: bool,
) -> (
    PathBuf,
    Config,
    [u8; EROFS_BLOB_ID_SIZE],
    HashMap<String, Vec<u8>>,
) {
    let corpus_dir = root.join("corpus");
    fs::create_dir_all(&corpus_dir).unwrap();
    // Two ~1.1 MiB incompressible-ish files so the blob spans multiple
    // 1 MiB chunk groups.
    let mut corpus = HashMap::new();
    for seed in 1u64..=2 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut data = vec![0u8; (1 << 20) + 64 * 1024];
        for byte in data.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        fs::write(corpus_dir.join(format!("file{seed}")), &data).unwrap();
        corpus.insert(format!("file{seed}"), data);
    }
    fs::create_dir_all(corpus_dir.join("dir")).unwrap();
    fs::write(corpus_dir.join("dir/small.txt"), b"small file").unwrap();
    corpus.insert("dir/small.txt".to_string(), b"small file".to_vec());
    fs::write(corpus_dir.join("tiny.txt"), b"hello").unwrap();
    corpus.insert("tiny.txt".to_string(), b"hello".to_vec());
    fs::write(corpus_dir.join("empty.txt"), b"").unwrap();
    corpus.insert("empty.txt".to_string(), Vec::new());
    symlink("file1", corpus_dir.join("link_to_file1")).unwrap();

    if dedup_corpus {
        let mut shifted = b"shifted-header:".to_vec();
        shifted.extend_from_slice(&corpus["file1"]);
        fs::write(corpus_dir.join("file1_shifted"), &shifted).unwrap();
        corpus.insert("file1_shifted".to_string(), shifted);
        fs::write(corpus_dir.join("file1_copy"), &corpus["file1"]).unwrap();
        corpus.insert("file1_copy".to_string(), corpus["file1"].clone());
        let mut holey = vec![0u8; 3 << 20];
        holey[..4096].copy_from_slice(&corpus["file2"][..4096]);
        holey[(2 << 20) + 5..(2 << 20) + 4101].copy_from_slice(&corpus["file2"][..4096]);
        fs::write(corpus_dir.join("holey"), &holey).unwrap();
        corpus.insert("holey".to_string(), holey);
    }
    if small_files {
        // Many small files of assorted sizes so chunks of every size land
        // around chunk group cuts.
        fs::create_dir_all(corpus_dir.join("small")).unwrap();
        let mut state = 0xdead_beef_u64;
        for i in 0..200u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = 1 + (state % 20_000) as usize;
            let data: Vec<u8> = (0..len).map(|j| (j as u32 * 31 + i) as u8).collect();
            let name = format!("small/f{i:03}");
            fs::write(corpus_dir.join(&name), &data).unwrap();
            corpus.insert(name, data);
        }
        // A small file that is all zero stays a hole.
        fs::write(corpus_dir.join("small/zeros"), vec![0u8; 3000]).unwrap();
        corpus.insert("small/zeros".to_string(), vec![0u8; 3000]);
    }

    let blob_dir = root.join("blobs");
    fs::create_dir_all(&blob_dir).unwrap();
    let staging = blob_dir.join("staging");
    let mut writer = BlobWriter::new(
        fs::File::create(&staging).unwrap(),
        FIXTURE_CHUNK_SIZE,
        BlobMetadataCompressor::Zstd,
        Some(BlobMetadataDigester::Blake3),
        true,
        BlobLayout::ChunkGroups {
            chunk_group_min_size: FIXTURE_CHUNK_GROUP_THRESHOLD,
        },
    )
    .unwrap();
    let mut inodes = build_tree(
        &corpus_dir,
        &mut writer,
        FIXTURE_CHUNK_SIZE,
        &HashSet::new(),
    )
    .unwrap();
    writer.finish().unwrap();
    resolve_chunk_addrs(&mut inodes, &writer).unwrap();

    let data_blob_id = writer.data_digest().unwrap();
    let blob_metadata = writer.blob_metadata().unwrap();
    let blocks = writer.total_block_count();
    set_root_prefetch_blobs_xattr(&mut inodes[0], &[1]).unwrap();
    let embedded_device_slots = [ErofsDeviceSlot::with_blob_id(blocks, &data_blob_id).unwrap()];
    let embedded_bootstrap_bytes = BootstrapBuilder::new(&mut inodes)
        .device_slots(&embedded_device_slots)
        .build()
        .unwrap();
    assert_eq!(
        embedded_bootstrap_bytes.len() % EROFS_BLOCK_SIZE as usize,
        0
    );

    let full_blob_digest = write_full_blob(
        &staging,
        &blob_dir,
        &embedded_bootstrap_bytes,
        &blob_metadata,
    );

    let device_slots = [ErofsDeviceSlot::with_blob_id(blocks, &full_blob_digest).unwrap()];
    let bootstrap_bytes = if flattened {
        BootstrapBuilder::new(&mut inodes)
            .device_slots(&device_slots)
            .flattened()
            .build()
            .unwrap()
    } else {
        BootstrapBuilder::new(&mut inodes)
            .device_slots(&device_slots)
            .build()
            .unwrap()
    };
    let bootstrap = root.join("bootstrap");
    fs::write(&bootstrap, &bootstrap_bytes).unwrap();

    let config = serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nstorage:\n  dir: {}\nprefetch:\n  scope: none\n",
        blob_dir.display(),
        root.join("cache").display(),
    ))
    .unwrap();

    (bootstrap, config, full_blob_digest, corpus)
}

fn write_full_blob(
    data_path: &Path,
    blob_dir: &Path,
    bootstrap_bytes: &[u8],
    blob_metadata: &nydus_format::blob::BlobMetadata,
) -> [u8; EROFS_BLOB_ID_SIZE] {
    let data = fs::read(data_path).unwrap();
    let full_blob_digest = FullBlob::new(&data)
        .with_bootstrap(bootstrap_bytes)
        .with_blob_metadata(blob_metadata)
        .with_blob_metadata_file()
        .save_in(blob_dir);
    fs::remove_file(data_path).unwrap();
    full_blob_digest
}

#[test]
fn core_describes_devices_and_fetches_aligned_ranges() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, blob_id, _corpus) = build_flattened_test_image(dir.path());
    let blob_id = BlobId::from(blob_id);

    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    assert_eq!(core.bootstrap_size, fs::metadata(&bootstrap).unwrap().len());
    assert_eq!(core.bootstrap_size % EROFS_BLOCK_SIZE as u64, 0);
    let blobs = core.blobs.prepare_all().unwrap();
    assert_eq!(blobs.len(), 1);
    let descriptor = &blobs[0];
    assert_eq!(descriptor.index, 1);
    assert_eq!(descriptor.id, blob_id);
    assert_eq!(
        descriptor.cache_size,
        descriptor.blocks * EROFS_BLOCK_SIZE as u64
    );
    assert!(descriptor.mapped_offset >= core.bootstrap_size);
    assert_eq!(
        descriptor.mapped_offset,
        descriptor.mapped_blkaddr * EROFS_BLOCK_SIZE as u64
    );
    let meta = fs::metadata(&descriptor.cache_path).unwrap();
    assert_eq!(meta.len(), descriptor.cache_size);
    assert_eq!(
        core.flat_size(),
        descriptor.mapped_offset + descriptor.cache_size
    );
    assert_eq!(
        core.bootstrap().metadata().unwrap().len(),
        core.bootstrap_size
    );
    assert!(core.zero_fd() >= 0);
    let bootstrap_ranges = core.fetch_flat_ranges(0, EROFS_BLOCK_SIZE as u64).unwrap();
    assert_eq!(bootstrap_ranges.len(), 1);
    assert_eq!(bootstrap_ranges[0].fd, core.bootstrap().as_raw_fd());
    assert_eq!(bootstrap_ranges[0].offset, 0);
    assert_eq!(bootstrap_ranges[0].source_offset, 0);
    assert_eq!(bootstrap_ranges[0].len, EROFS_BLOCK_SIZE as u64);

    // Fetch a block-aligned range spanning more than one chunk group's worth
    // of data; the cache file should be populated for that range and a second
    // fetch is idempotent. The dense blob address space is independent of
    // path order, so exact file content is covered by the static read API
    // test below.
    let block = EROFS_BLOCK_SIZE as u64;
    let (blob_offset, len) = (block, 272 * block);
    let offset = descriptor.mapped_offset + blob_offset;
    assert!(core.probe_flat_ranges(offset, len).unwrap().is_empty());
    let fd_ranges = core.fetch_flat_ranges(offset, len).unwrap();
    assert_eq!(fd_ranges.len(), 1);
    assert_eq!(fd_ranges[0].offset, blob_offset);
    assert_eq!(fd_ranges[0].len, len);
    assert_eq!(fd_ranges[0].source_offset, offset);
    assert_ne!(fd_ranges[0].fd, core.zero_fd());
    core.blobs.fetch(&blob_id, blob_offset, len).unwrap();
    let cached = fs::read(&descriptor.cache_path).unwrap();
    assert!(cached[blob_offset as usize..(blob_offset + len) as usize]
        .iter()
        .any(|byte| *byte != 0));
    assert_eq!(core.probe_flat_ranges(offset, len).unwrap(), fd_ranges);

    // Idempotent re-fetch and zero-length fetch are fine.
    core.blobs.fetch(&blob_id, blob_offset, len).unwrap();
    core.blobs.fetch(&blob_id, 0, 0).unwrap();

    // The fetched range touched chunk groups of blob 1 in address order,
    // each recorded once.
    let ondemand = core.ondemand_snapshot();
    assert!(!ondemand.entries.is_empty());
    assert!(ondemand.entries.iter().all(|entry| entry.blob_index == 1));
    assert!(ondemand
        .entries
        .windows(2)
        .all(|pair| pair[0].chunk_group_index < pair[1].chunk_group_index));
    assert_eq!(
        core.ondemand_json(),
        serde_json::to_string(&ondemand).unwrap()
    );

    // Unaligned ranges and unknown blobs are rejected.
    assert!(core.blobs.fetch(&blob_id, 1, block).is_err());
    assert!(core.blobs.fetch(&blob_id, 0, block + 1).is_err());
    assert!(core
        .blobs
        .fetch(&BlobId::from([0u8; 32]), 0, block)
        .is_err());

    // Out-of-range fetch fails rather than fabricating data.
    assert!(core
        .blobs
        .fetch(&blob_id, descriptor.cache_size, block)
        .is_err());
}

#[test]
fn flat_chunk_group_ranges_expand_only_accessed_chunk_groups() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, id, _) = build_flattened_test_image(dir.path());
    let meta = nydus_format::blob::BlobMetadata::from_path(
        &dir.path()
            .join("blobs")
            .join(format!("{}.blob.meta", hex::encode(id))),
    )
    .unwrap();
    let groups: Vec<_> = meta
        .chunk_groups()
        .map(|group| group.logical_range())
        .collect();
    assert!(groups.len() > 2);
    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    let base = FLATTENED_BLOB_ALIGNMENT;
    let group = &groups[1];
    let offset = base + group.start + 4096;
    let expanded = core.fetch_flat_chunk_group_ranges(offset, 4096).unwrap();
    assert_eq!(expanded.len(), 1);
    assert_eq!(expanded[0].offset, group.start);
    assert_eq!(expanded[0].source_offset, base + group.start);
    assert_eq!(expanded[0].len, group.end - group.start);
    assert_eq!(
        core.probe_flat_ranges(base + group.start, group.end - group.start)
            .unwrap(),
        expanded
    );
    assert_eq!(core.ondemand_snapshot().entries.len(), 1);
    assert_eq!(core.ondemand_snapshot().entries[0].chunk_group_index, 1);
    assert_eq!(
        core.fetch_flat_chunk_group_ranges(offset, 4096).unwrap(),
        expanded
    );
    let exact = core.fetch_flat_ranges(offset, 4096).unwrap();
    assert_eq!(exact[0].source_offset, offset);
    assert_eq!(exact[0].len, 4096);
    // A request crossing two chunk groups returns their combined range.
    let crossed = core
        .fetch_flat_chunk_group_ranges(base + group.end - 1, 2)
        .unwrap();
    assert_eq!(crossed.len(), 1);
    assert_eq!(crossed[0].source_offset, base + group.start);
    assert_eq!(crossed[0].len, groups[2].end - group.start);
    assert_eq!(core.ondemand_snapshot().entries.len(), 2);
    assert_eq!(core.ondemand_snapshot().entries[1].chunk_group_index, 2);
    let tail = core
        .fetch_flat_chunk_group_ranges(core.flat_size() - 1, 4096)
        .unwrap();
    assert_eq!(
        tail.last().unwrap().source_offset + tail.last().unwrap().len,
        core.flat_size()
    );
    assert!(core
        .fetch_flat_chunk_group_ranges(core.flat_size(), 1)
        .unwrap()
        .is_empty());
    assert!(core
        .fetch_flat_chunk_group_ranges(u64::MAX, 0)
        .unwrap()
        .is_empty());
    assert!(core.fetch_flat_chunk_group_ranges(u64::MAX, 1).is_err());
}

#[test]
fn flat_geometry_does_not_prepare_caches_for_bootstrap_or_holes() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, blob_id, _) = build_flattened_test_image(dir.path());
    fs::remove_file(dir.path().join("blobs").join(hex::encode(blob_id))).unwrap();
    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    let start = FLATTENED_BLOB_ALIGNMENT;
    assert!(start > core.bootstrap_size);
    let ranges = core.probe_flat_ranges(0, start).unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0].fd, core.bootstrap().as_raw_fd());
    assert_eq!(ranges[1].fd, core.zero_fd());
    assert_eq!(ranges[1].source_offset, core.bootstrap_size);
    assert_eq!(ranges[1].len, start - core.bootstrap_size);
    assert_eq!(
        core.fetch_flat_chunk_group_ranges(0, start).unwrap(),
        ranges
    );
    // Actual blob I/O still surfaces the unavailable source; the explicit
    // public preparation API also keeps its original eager behavior.
    assert!(core.probe_flat_ranges(start, 4096).is_err());
    assert!(core.blobs.flat_layout().is_err());
}

fn build_native_layer(store: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    use nydus::build::{build_image, BuildImageOptions, NativeLayout};

    let source = store.join(format!("{name}.src"));
    fs::create_dir(&source).unwrap();
    for (name, contents) in files {
        fs::write(source.join(name), contents).unwrap();
    }
    let options = BuildImageOptions::new(
        source,
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        false,
    )
    .unwrap()
    .with_native(NativeLayout::Plain, 0)
    .unwrap();
    let staging = store.join(format!("{name}.tmp"));
    let image = build_image(&options, fs::File::create(&staging).unwrap()).unwrap();
    let path = store.join(hex::encode(image.full_blob_digest));
    fs::rename(staging, &path).unwrap();
    path
}

#[test]
fn flat_ranges_leave_unrelated_blobs_unopened() {
    use nydus::build::merge::{merge_sources_to_bootstrap_bytes, WhiteoutSpec};

    let dir = tempdir().unwrap();
    let store = dir.path().join("store");
    fs::create_dir(&store).unwrap();
    let lower = build_native_layer(&store, "lower", &[("a", &vec![0xa1u8; 9000])]);
    let upper = build_native_layer(&store, "upper", &[("b", &vec![0xb2u8; 5000])]);
    let bootstrap = dir.path().join("image.boot");
    fs::write(
        &bootstrap,
        merge_sources_to_bootstrap_bytes(&[lower.clone(), upper.clone()], WhiteoutSpec::Oci)
            .unwrap(),
    )
    .unwrap();
    let reader = ErofsReader::open_metadata_only(&bootstrap).unwrap();
    let infos = reader.blob_infos().unwrap();
    let config = serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nstorage:\n  dir: {}\nprefetch:\n  scope: none\n",
        store.display(),
        dir.path().join("cache").display(),
    ))
    .unwrap();
    // A partial request must work even if an unrelated blob is unavailable.
    // Keep a cache dir so construction itself does not validate raw devices.
    fs::remove_file(&upper).unwrap();
    for mode in 0..3 {
        let core = NydusCore::new(&bootstrap, config.clone(), None).unwrap();
        let offset = infos[0].mapped_blkaddr * EROFS_BLOCK_SIZE as u64;
        let len = infos[0].blocks * EROFS_BLOCK_SIZE as u64;
        let ranges = match mode {
            0 => core.fetch_flat_ranges(offset, len).unwrap(),
            1 => core.probe_flat_ranges(offset, len).unwrap(),
            _ => core.fetch_flat_chunk_group_ranges(offset, len).unwrap(),
        };
        let mut actual = vec![0; len as usize];
        nydus_core::extent::MmapCache::default()
            .copy_ranges(&ranges, offset, core.zero_fd(), &mut actual)
            .unwrap();
        assert_eq!(actual, fs::read(&lower).unwrap()[..len as usize]);
        assert_eq!(ranges, core.probe_flat_ranges(offset, len).unwrap());
        // Errors still surface when a request reaches the missing blob;
        // explicit whole-image preparation retains its eager behavior.
        let missing = infos[1].mapped_blkaddr * EROFS_BLOCK_SIZE as u64;
        assert!(core.fetch_flat_ranges(missing, 4096).is_err());
        assert!(core.fetch_flat_chunk_group_ranges(missing, 4096).is_err());
        assert!(core.blobs.flat_layout().is_err());
    }
}

#[test]
fn core_maps_local_native_layers_without_a_cache() {
    use nydus::build::merge::{merge_sources_to_bootstrap_bytes, WhiteoutSpec};

    let dir = tempdir().unwrap();
    let store = dir.path().join("store");
    fs::create_dir(&store).unwrap();
    let lower = build_native_layer(&store, "lower", &[("a", &vec![0xa1u8; 9000])]);
    let upper = build_native_layer(&store, "upper", &[("b", &vec![0xb2u8; 5000])]);
    let bootstrap = dir.path().join("image.boot");
    fs::write(
        &bootstrap,
        merge_sources_to_bootstrap_bytes(&[lower.clone(), upper.clone()], WhiteoutSpec::Oci)
            .unwrap(),
    )
    .unwrap();
    let config = serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nprefetch:\n  scope: none\n",
        store.display(),
    ))
    .unwrap();
    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    let blobs = core.blobs.prepare_all().unwrap();
    assert_eq!(blobs.len(), 2);
    for (blob, source) in blobs.iter().zip([&lower, &upper]) {
        assert_eq!(&blob.cache_path, source);
        assert!(core.blobs.is_all_ready(&blob.id).unwrap());
        let extents = core
            .fetch_flat_ranges(blob.mapped_offset, blob.cache_size)
            .unwrap();
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].offset, 0);
        assert_eq!(extents[0].len, blob.cache_size);
        assert_eq!(extents[0].source_offset, blob.mapped_offset);
        let mut mapped = vec![0u8; blob.cache_size as usize];
        nydus_storage::io::pread_exact(extents[0].fd, &mut mapped, 0).unwrap();
        assert_eq!(
            mapped,
            fs::read(source).unwrap()[..blob.cache_size as usize]
        );
        assert_eq!(
            core.probe_flat_ranges(blob.mapped_offset, blob.cache_size)
                .unwrap(),
            extents
        );
    }
    let extents = core.fetch_flat_ranges(0, core.flat_size()).unwrap();
    assert_eq!(
        core.fetch_flat_chunk_group_ranges(0, core.flat_size())
            .unwrap(),
        extents
    );
    assert_eq!(
        extents,
        core.probe_flat_ranges(0, core.flat_size()).unwrap()
    );
    let mut cursor = 0;
    for extent in &extents {
        assert_eq!(extent.source_offset, cursor);
        cursor += extent.len;
    }
    assert_eq!(cursor, core.flat_size());
    assert!(!dir.path().join("cache").exists());
    assert_eq!(
        core.fs.open("/a").unwrap().read().unwrap(),
        vec![0xa1u8; 9000]
    );
    assert_eq!(
        core.fs.open("/b").unwrap().read().unwrap(),
        vec![0xb2u8; 5000]
    );
}

#[test]
fn core_requires_a_cache_for_chunked_layers() {
    let dir = tempdir().unwrap();
    let (bootstrap, mut config, _, _) = build_flattened_test_image(dir.path());
    config.storage.dir = None;
    let error = NydusCore::new(&bootstrap, config, None).err().unwrap();
    assert!(
        error.to_string().contains("storage.dir is required"),
        "{error}"
    );
}

#[test]
fn flattened_bootstrap_records_mapped_device_slots() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, blob_id, _corpus) = build_test_image(dir.path());
    let reader = ErofsReader::open_metadata_only(&bootstrap).unwrap();
    let blob_infos = reader.blob_infos().unwrap();
    assert_eq!(blob_infos.len(), 1);
    assert_eq!(blob_infos[0].blob_id, blob_id);
    assert_eq!(blob_infos[0].mapped_blkaddr, 0);

    let corpus_dir = dir.path().join("corpus");
    let blob_dir = dir.path().join("second-blobs");
    fs::create_dir_all(&blob_dir).unwrap();
    let staging = blob_dir.join("staging");
    let mut writer = BlobWriter::new(
        fs::File::create(&staging).unwrap(),
        FIXTURE_CHUNK_SIZE,
        BlobMetadataCompressor::Zstd,
        Some(BlobMetadataDigester::Blake3),
        true,
        BlobLayout::ChunkGroups {
            chunk_group_min_size: FIXTURE_CHUNK_GROUP_THRESHOLD,
        },
    )
    .unwrap();
    let mut inodes = build_tree(
        &corpus_dir,
        &mut writer,
        FIXTURE_CHUNK_SIZE,
        &HashSet::new(),
    )
    .unwrap();
    writer.finish().unwrap();
    resolve_chunk_addrs(&mut inodes, &writer).unwrap();

    let second_blob_id = writer.data_digest().unwrap();
    let device_slots = [
        ErofsDeviceSlot::with_blob_id(blob_infos[0].blocks, &blob_id).unwrap(),
        ErofsDeviceSlot::with_blob_id(writer.total_block_count(), &second_blob_id).unwrap(),
    ];
    set_root_prefetch_blobs_xattr(&mut inodes[0], &[1, 2]).unwrap();
    let flattened = BootstrapBuilder::new(&mut inodes)
        .device_slots(&device_slots)
        .flattened()
        .build()
        .unwrap();
    assert_eq!(flattened.len() % EROFS_BLOCK_SIZE as usize, 0);

    let sb_offset = nydus_format::erofs::EROFS_SUPER_OFFSET as usize;
    let checksum = u32::from_le_bytes(flattened[sb_offset + 4..sb_offset + 8].try_into().unwrap());
    let mut block0 = flattened[sb_offset..EROFS_BLOCK_SIZE as usize].to_vec();
    block0[4..8].fill(0);
    assert_eq!(checksum, !crc32c_append(0u32, &block0));

    let flattened_path = dir.path().join("flattened.bootstrap");
    fs::write(&flattened_path, flattened).unwrap();
    let flattened_reader = ErofsReader::open_metadata_only(&flattened_path).unwrap();
    let infos = flattened_reader.blob_infos().unwrap();
    assert_eq!(infos.len(), 2);

    let first_offset = (fs::metadata(&flattened_path).unwrap().len() + FLATTENED_BLOB_ALIGNMENT
        - 1)
        & !(FLATTENED_BLOB_ALIGNMENT - 1);
    let second_offset =
        (first_offset + infos[0].blocks * EROFS_BLOCK_SIZE as u64 + FLATTENED_BLOB_ALIGNMENT - 1)
            & !(FLATTENED_BLOB_ALIGNMENT - 1);
    assert_eq!(
        infos[0].mapped_blkaddr,
        first_offset / EROFS_BLOCK_SIZE as u64
    );
    assert_eq!(
        infos[1].mapped_blkaddr,
        second_offset / EROFS_BLOCK_SIZE as u64
    );
    assert!(infos[1].mapped_blkaddr > infos[0].mapped_blkaddr);

    // Only the first compressed blob exists in the configured store. Chunk
    // group expansion must not prepare the second blob's metadata, even on a hit.
    let core = NydusCore::new(&flattened_path, config, None).unwrap();
    let ranges = core
        .fetch_flat_chunk_group_ranges(first_offset + 4096, 4096)
        .unwrap();
    assert_eq!(ranges.len(), 1);
    assert!(ranges[0].source_offset >= first_offset);
    assert!(ranges[0].source_offset + ranges[0].len <= first_offset + infos[0].blocks * 4096);
    assert_eq!(
        core.fetch_flat_chunk_group_ranges(first_offset + 4096, 4096)
            .unwrap(),
        ranges
    );
    assert!(core
        .ondemand_snapshot()
        .entries
        .iter()
        .all(|entry| entry.blob_index == 1));
    assert!(core
        .fetch_flat_chunk_group_ranges(second_offset, 4096)
        .is_err());
}

#[test]
fn core_static_filesystem_api_reads_metadata_and_data() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, blob_id, corpus) = build_test_image(dir.path());
    let blob_id = BlobId::from(blob_id);

    let core = NydusCore::new(&bootstrap, config, None).unwrap();

    let root_entry = core.fs.open("/").unwrap();
    let root = root_entry.metadata().unwrap();
    assert_eq!(root.file_type, FileType::Directory);

    let entries = root_entry.read_dir().unwrap();
    let names = entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect::<Vec<_>>();
    assert!(names.contains(&"file1"));
    assert!(names.contains(&"dir"));
    assert!(names.contains(&"link_to_file1"));

    let file1_entry = core.fs.open("file1").unwrap();
    let file1 = file1_entry.metadata().unwrap();
    assert_eq!(file1.file_type, FileType::RegularFile);
    assert!(file1.size >= corpus["file1"].len() as u64);

    let all = file1_entry.read().unwrap();
    assert_eq!(&all[..corpus["file1"].len()], corpus["file1"].as_slice());
    assert!(all[corpus["file1"].len()..].iter().all(|byte| *byte == 0));

    let mut buf = vec![0u8; 4097];
    let read = file1_entry.read_at(12345, &mut buf).unwrap();
    assert_eq!(read, buf.len());
    assert_eq!(&buf, &corpus["file1"][12345..12345 + read]);
    let mut second = vec![0u8; 32];
    let read = file1_entry.read_at(777, &mut second).unwrap();
    assert_eq!(read, second.len());
    assert_eq!(&second, &corpus["file1"][777..777 + read]);

    let tiny = core.fs.open("tiny.txt").unwrap().read().unwrap();
    assert_eq!(
        &tiny[..corpus["tiny.txt"].len()],
        corpus["tiny.txt"].as_slice()
    );
    assert!(tiny[corpus["tiny.txt"].len()..]
        .iter()
        .all(|byte| *byte == 0));
    assert!(core
        .fs
        .open("empty.txt")
        .unwrap()
        .read()
        .unwrap()
        .is_empty());
    let small = core.fs.open("dir/small.txt").unwrap().read().unwrap();
    assert_eq!(
        &small[..corpus["dir/small.txt"].len()],
        corpus["dir/small.txt"].as_slice()
    );
    assert!(small[corpus["dir/small.txt"].len()..]
        .iter()
        .all(|byte| *byte == 0));
    assert!(matches!(
        core.fs.open("dir/missing.txt"),
        Err(nydus_error::Error::NotFound(_))
    ));
    assert!(matches!(
        core.fs.open("file1/child"),
        Err(nydus_error::Error::InvalidParameter(_))
    ));

    let link_entry = core.fs.open("link_to_file1").unwrap();
    let link = link_entry.read_link().unwrap();
    assert_eq!(link, b"file1");
    assert_eq!(link_entry.read_link().unwrap(), b"file1");
    let link_meta = link_entry.metadata().unwrap();
    assert_eq!(link_meta.file_type, FileType::Symlink);

    let xattrs = root_entry.xattrs().unwrap();
    assert!(xattrs.iter().any(|(name, value)| {
        name.as_slice() == b"trusted.nydus.prefetch.blobs" && value.as_slice() == b"1"
    }));

    let blobs = core.blobs.prepare_all().unwrap();
    let cached = fs::read(&blobs[0].cache_path).unwrap();
    assert!(cached.iter().any(|byte| *byte != 0));
    assert_eq!(blobs[0].id, blob_id);
}

const SPARSE_FILE_SIZE: u64 = 4 * EROFS_BLOCK_SIZE as u64 + 17;

fn build_sparse_core(dir: &Path) -> (NydusCore, Vec<u8>) {
    let block = EROFS_BLOCK_SIZE as u64;
    let mut options = IncrementalWriterOptions::new(dir.to_path_buf());
    options.chunk_size = EROFS_BLOCK_SIZE;
    let mut writer = IncrementalWriter::create(options).unwrap();
    writer
        .create_file(
            Path::new("sparse"),
            SPARSE_FILE_SIZE,
            CreateFileOptions::default(),
        )
        .unwrap();
    let data: Vec<_> = (0..block).map(|i| (i % 251) as u8).collect();
    writer.write_at(Path::new("sparse"), block, &data).unwrap();
    writer.commit().unwrap();
    let config = serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nstorage:\n  dir: {}\nprefetch:\n  scope: none\n",
        dir.display(),
        dir.join("cache").display(),
    ))
    .unwrap();
    let core = NydusCore::new(&dir.join("image.boot"), config, None).unwrap();
    (core, data)
}

fn hole(core: &NydusCore, source_offset: u64, len: u64) -> Extent {
    Extent {
        fd: core.zero_fd(),
        offset: 0,
        len,
        source_offset,
    }
}

#[test]
fn fetch_ranges_and_probe_ranges_return_holes_without_downloading_the_blob() {
    let dir = tempdir().unwrap();
    let (core, _) = build_sparse_core(dir.path());
    let block = EROFS_BLOCK_SIZE as u64;
    let size = SPARSE_FILE_SIZE;
    let node = core.fs.open("sparse").unwrap();
    let blobs = core.blobs.prepare_all().unwrap();
    fs::rename(
        dir.path().join(blobs[0].id.to_string()),
        dir.path().join("unavailable"),
    )
    .unwrap();
    let cache = fs::read(&blobs[0].cache_path).unwrap();
    let test_cases = vec![
        (17, block - 17, vec![hole(&core, 17, block - 17)]),
        (
            2 * block + 9,
            size,
            vec![hole(&core, 2 * block + 9, size - 2 * block - 9)],
        ),
        (size, 10, vec![]),
        (1, 0, vec![]),
    ];

    for (offset, len, expected) in test_cases {
        assert_eq!(
            node.fetch_ranges(offset, len).unwrap(),
            expected,
            "{offset} {len}"
        );
        assert_eq!(
            node.probe_ranges(offset, len).unwrap(),
            expected,
            "{offset} {len}"
        );
        node.fetch(offset, len).unwrap();
    }

    assert_eq!(
        node.probe_ranges(block - 7, size - block + 7).unwrap(),
        vec![
            hole(&core, block - 7, 7),
            hole(&core, 2 * block, size - 2 * block)
        ]
    );
    assert!(core.ondemand_snapshot().entries.is_empty());
    assert_eq!(fs::read(&blobs[0].cache_path).unwrap(), cache);
}

#[test]
fn fetch_ranges_and_probe_ranges_reject_an_overflowing_range() {
    let dir = tempdir().unwrap();
    let (core, _) = build_sparse_core(dir.path());

    let node = core.fs.open("sparse").unwrap();

    assert!(matches!(
        node.fetch_ranges(1, u64::MAX),
        Err(Error::Overflow(_))
    ));
    assert!(matches!(
        node.probe_ranges(1, u64::MAX),
        Err(Error::Overflow(_))
    ));
}

#[test]
fn fetch_ranges_reads_an_unaligned_subrange_of_a_chunk() {
    let dir = tempdir().unwrap();
    let (core, data) = build_sparse_core(dir.path());
    let node = core.fs.open("sparse").unwrap();
    let offset = EROFS_BLOCK_SIZE as u64 + 17;
    let mut actual = [0; 512];
    let len = actual.len() as u64;

    assert!(node.probe_ranges(offset, len).unwrap().is_empty());
    let ranges = node.fetch_ranges(offset, len).unwrap();
    let [extent] = ranges.as_slice() else {
        panic!("expected one extent, got {ranges:?}");
    };
    assert_eq!((extent.source_offset, extent.len), (offset, len));
    assert_eq!(node.probe_ranges(offset, len).unwrap(), ranges);
    pread_exact(extent.fd, &mut actual, extent.offset).unwrap();
    assert_eq!(actual, data[17..17 + actual.len()]);
}

#[test]
fn fetch_ranges_maps_the_data_between_holes_at_its_file_offset() {
    let dir = tempdir().unwrap();
    let (core, data) = build_sparse_core(dir.path());
    let block = EROFS_BLOCK_SIZE as u64;
    let size = SPARSE_FILE_SIZE;
    let node = core.fs.open("sparse").unwrap();
    let offset = block - 7;
    let len = size - offset;

    let ranges = node.fetch_ranges(offset, len).unwrap();

    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0], hole(&core, offset, 7));
    assert_ne!(ranges[1].fd, core.zero_fd());
    assert_eq!(
        (ranges[1].offset, ranges[1].len, ranges[1].source_offset),
        (0, block, block)
    );
    assert_eq!(ranges[2], hole(&core, 2 * block, size - 2 * block));
    assert_eq!(node.probe_ranges(offset, len).unwrap(), ranges);
    let mut actual = Vec::new();
    for range in ranges {
        let start = actual.len();
        actual.resize(start + range.len as usize, 0xff);
        pread_exact(range.fd, &mut actual[start..], range.offset).unwrap();
    }
    let mut expected = vec![0; len as usize];
    expected[7..7 + data.len()].copy_from_slice(&data);
    assert_eq!(actual, expected);
}

fn build_special_file_cores(dir: &Path) -> (NydusCore, NydusCore) {
    let source = dir.join("source");
    fs::create_dir(&source).unwrap();
    symlink("target", source.join("symlink")).unwrap();
    let _listener = UnixListener::bind(source.join("socket")).unwrap();
    let fifo = CString::new(source.join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let layer = dir.join("devices.tar");
    let mut archive = tar::Builder::new(fs::File::create(&layer).unwrap());
    for (name, entry_type, major, minor) in [
        ("char", tar::EntryType::Char, 1, 3),
        ("block", tar::EntryType::Block, 8, 0),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_path(name).unwrap();
        header.set_size(0);
        header.set_mode(0o600);
        header.set_device_major(major).unwrap();
        header.set_device_minor(minor).unwrap();
        header.set_cksum();
        archive.append(&header, &[][..]).unwrap();
    }
    archive.finish().unwrap();
    let options = BuildImageOptions::new(
        source,
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap();
    let config = serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nstorage:\n  dir: {}\nprefetch:\n  scope: none\n",
        dir.display(),
        dir.join("cache").display(),
    ))
    .unwrap();
    let open_core = |name: &str, image: Image, blob: Vec<u8>| {
        fs::write(dir.join(hex::encode(image.full_blob_digest)), blob).unwrap();
        let bootstrap = dir.join(name);
        fs::write(&bootstrap, image.standalone_bootstrap.unwrap()).unwrap();
        NydusCore::new(&bootstrap, config.clone(), None).unwrap()
    };

    let mut blob = Vec::new();
    let image = build_image(&options, &mut blob).unwrap();
    let core = open_core("image.boot", image, blob);
    let mut blob = Vec::new();
    let image = build_image_from_tar_layer(&options, &layer, &mut blob).unwrap();
    (core, open_core("devices.boot", image, blob))
}

#[test]
fn open_rejects_parent_and_non_utf8_paths() {
    let dir = tempdir().unwrap();
    let (core, _) = build_special_file_cores(dir.path());
    let test_cases: Vec<(&[u8], fn(Error))> = vec![
        (b"..", |err| assert!(matches!(err, Error::Unsupported(_)))),
        (b"/../symlink", |err| {
            assert!(matches!(err, Error::Unsupported(_)))
        }),
        (b"./../socket", |err| {
            assert!(matches!(err, Error::Unsupported(_)))
        }),
        (b"invalid-\xff", |err| {
            assert!(matches!(err, Error::InvalidParameter(_)))
        }),
    ];

    for (path, assert_fn) in test_cases {
        assert_fn(core.fs.open(OsStr::from_bytes(path)).err().unwrap());
    }
}

#[test]
fn special_files_report_their_type_and_reject_data_operations() {
    let dir = tempdir().unwrap();
    let (core, devices) = build_special_file_cores(dir.path());
    let test_cases = vec![
        (&core, "symlink", FileType::Symlink, 0),
        (&core, "fifo", FileType::Fifo, 0),
        (&core, "socket", FileType::Socket, 0),
        (
            &devices,
            "char",
            FileType::CharDevice,
            libc::makedev(1, 3) as u32,
        ),
        (
            &devices,
            "block",
            FileType::BlockDevice,
            libc::makedev(8, 0) as u32,
        ),
    ];

    for (image, name, file_type, rdev) in test_cases {
        let entries = image.fs.open("/").unwrap().read_dir().unwrap();
        let node = image.fs.open(name).unwrap();
        let metadata = node.metadata().unwrap();

        assert_eq!(metadata.file_type, file_type, "{name}");
        assert_eq!(metadata.rdev, rdev, "{name}");
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .file_type,
            file_type,
            "{name}"
        );
        assert!(
            matches!(node.read(), Err(Error::InvalidParameter(_))),
            "{name}"
        );
        assert!(
            matches!(node.read_at(0, &mut [0]), Err(Error::InvalidParameter(_))),
            "{name}"
        );
        assert!(
            matches!(node.read_dir(), Err(Error::InvalidParameter(_))),
            "{name}"
        );
        assert!(
            matches!(node.fetch(0, 1), Err(Error::InvalidParameter(_))),
            "{name}"
        );
        for len in [0, 1] {
            assert!(
                matches!(node.fetch_ranges(0, len), Err(Error::InvalidParameter(_))),
                "{name}"
            );
            assert!(
                matches!(node.probe_ranges(0, len), Err(Error::InvalidParameter(_))),
                "{name}"
            );
        }
        assert_eq!(node.read_at(0, &mut []).unwrap(), 0, "{name}");
        node.fetch(0, 0).unwrap();
    }
}

#[test]
fn read_link_reads_only_symlinks() {
    let dir = tempdir().unwrap();
    let (core, devices) = build_special_file_cores(dir.path());
    let test_cases = vec![
        (&core, "fifo"),
        (&core, "socket"),
        (&devices, "char"),
        (&devices, "block"),
    ];

    assert_eq!(
        core.fs.open("symlink").unwrap().read_link().unwrap(),
        b"target"
    );
    for (image, name) in test_cases {
        let node = image.fs.open(name).unwrap();
        assert!(
            matches!(node.read_link(), Err(Error::InvalidParameter(_))),
            "{name}"
        );
    }
}

#[test]
fn node_fetch_populates_blob_cache_without_reading_data() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, _blob_id, _corpus) = build_test_image(dir.path());

    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    let blobs = core.blobs.prepare_all().unwrap();
    let before = fs::read(&blobs[0].cache_path).unwrap();
    assert!(before.iter().all(|byte| *byte == 0));

    let file1_entry = core.fs.open("file1").unwrap();
    assert!(file1_entry.probe_ranges(12345, 4097).unwrap().is_empty());
    let ranges = file1_entry.fetch_ranges(12345, 4097).unwrap();
    assert!(!ranges.is_empty());
    assert_eq!(ranges[0].source_offset, 12345);
    assert_ne!(ranges[0].fd, core.zero_fd());
    file1_entry.fetch(12345, 4097).unwrap();
    assert_eq!(file1_entry.probe_ranges(12345, 4097).unwrap(), ranges);

    let after = fs::read(&blobs[0].cache_path).unwrap();
    assert!(after.iter().any(|byte| *byte != 0));
    file1_entry.fetch(0, 0).unwrap();
    core.fs.open("/").unwrap().fetch(0, 4096).unwrap_err();
}

#[test]
fn core_reads_back_duplicate_corpus_image() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, _blob_id, corpus) = build_duplicate_corpus_test_image(dir.path());

    let core = NydusCore::new(&bootstrap, config, None).unwrap();

    for (name, expected) in &corpus {
        let entry = core.fs.open(name).unwrap();
        let all = entry.read().unwrap();
        assert_eq!(
            &all[..expected.len()],
            expected.as_slice(),
            "content mismatch for {name}"
        );
        assert!(
            all[expected.len()..].iter().all(|byte| *byte == 0),
            "tail padding not zero for {name}"
        );
    }

    let entry = core.fs.open("file1_shifted").unwrap();
    let mut buf = vec![0u8; 100_000];
    let read = entry.read_at(123_457, &mut buf).unwrap();
    assert_eq!(read, buf.len());
    assert_eq!(&buf, &corpus["file1_shifted"][123_457..123_457 + read]);

    let file1_entry = core.fs.open("file1").unwrap();
    file1_entry.fetch(12345, 4097).unwrap();
    assert!(!file1_entry.probe_ranges(12345, 4097).unwrap().is_empty());
}

/// Small files: every file is its own chunk on its own padded block, the
/// chunk groups span a variable number of blocks, and every file reads back
/// through the padded cache exactly as built (whole, at random offsets and
/// via the fetch API the DAX path uses).
#[test]
fn core_reads_back_small_files_image() {
    let dir = tempdir().unwrap();
    let (bootstrap, config, blob_id, corpus) = build_small_files_test_image(dir.path());

    let blob_metadata = nydus_format::blob::BlobMetadata::from_path(
        &dir.path()
            .join("blobs")
            .join(format!("{}.blob.meta", hex::encode(blob_id))),
    )
    .unwrap();
    // One chunk per small file (zeros is a hole) plus the chunks of the
    // large files; every chunk group carries a digest.
    let small_chunks = (0..blob_metadata.chunk_count())
        .filter(|index| blob_metadata.chunk_length(*index).unwrap() <= 20_000)
        .count();
    assert_eq!(small_chunks, 202);
    assert_eq!(
        blob_metadata.digester().unwrap(),
        Some(BlobMetadataDigester::Blake3)
    );
    let groups: Vec<_> = blob_metadata.chunk_groups().collect();
    assert!(groups.len() > 1);
    assert!(groups
        .iter()
        .all(|group| u64::from(group.uncompressed_size()) <= group.logical_size()));
    assert!(groups
        .iter()
        .any(|group| u64::from(group.uncompressed_size()) < group.logical_size()));
    assert!(blob_metadata.uncompressed_size() < blob_metadata.logical_size());

    let core = NydusCore::new(&bootstrap, config, None).unwrap();
    for (name, expected) in &corpus {
        let entry = core.fs.open(name).unwrap();
        let all = entry.read().unwrap();
        assert_eq!(
            &all[..expected.len()],
            expected.as_slice(),
            "content mismatch for {name}"
        );
        assert!(
            all[expected.len()..].iter().all(|byte| *byte == 0),
            "tail padding not zero for {name}"
        );
    }

    let entry = core.fs.open("file1_shifted").unwrap();
    let mut buf = vec![0u8; 100_000];
    let read = entry.read_at(123_457, &mut buf).unwrap();
    assert_eq!(read, buf.len());
    assert_eq!(&buf, &corpus["file1_shifted"][123_457..123_457 + read]);

    // The cache mirrors the padded address space: a small file's fetch
    // range maps straight into the cache file at its own block.
    let small = core.fs.open("small/f001").unwrap();
    let ranges = small
        .fetch_ranges(0, corpus["small/f001"].len() as u64)
        .unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].offset % EROFS_BLOCK_SIZE as u64, 0);
    assert_ne!(ranges[0].fd, core.zero_fd());
    let blobs = core.blobs.prepare_all().unwrap();
    let cache = fs::read(&blobs[0].cache_path).unwrap();
    let start = ranges[0].offset as usize;
    assert_eq!(
        &cache[start..start + corpus["small/f001"].len()],
        corpus["small/f001"].as_slice()
    );
}
