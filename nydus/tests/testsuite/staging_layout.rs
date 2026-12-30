#![allow(clippy::type_complexity)]

use nydus_backend::Local;
use nydus_config::Config;
use nydus_core::build::bootstrap::patch_device_slots;
use nydus_core::writer::{
    CreateFileOptions, IncrementalWriter, IncrementalWriterOptions, PackOptions, StagingLayout,
};
use nydus_core::{CacheOptions, ErofsReader, Metrics, NydusCore};
use nydus_format::blob::{BlobMetadata, BlobMetadataCompressor, BlobMetadataDigester};
use nydus_format::erofs::{
    ErofsChunkAddr, ErofsChunkIndex, ErofsDeviceSlot, ErofsSuperblock, EROFS_BLOCK_SIZE,
    EROFS_CHUNK_INDEX_SIZE, EROFS_DEVICESLOT_SIZE, EROFS_SLOTSIZE, EROFS_SUPER_OFFSET,
};
use nydus_storage::chunk_group_map::ChunkGroupMap;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::ptr::NonNull;
use std::sync::Arc;
use tempfile::tempdir;

const BLOCK_SIZE: usize = EROFS_BLOCK_SIZE as usize;
const STAGING_INPUT_FILES: [&str; 3] = [
    StagingLayout::BOOTSTRAP,
    StagingLayout::META,
    StagingLayout::DATA,
];

#[derive(Debug, Clone, Eq, PartialEq)]
struct PackOutcome {
    pruned: bool,
    compacted: bool,
    blob_digest: Option<String>,
    blob_size: Option<u64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CacheWarmth {
    Cold,
    Partial,
    Full,
}

struct FailingSink;

impl Write for FailingSink {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("injected upload failure"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn find_path(reader: &ErofsReader, path: &str) -> u64 {
    let mut nid = reader.superblock().root_nid();
    for component in Path::new(path).components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        let inode = reader.inode(nid).unwrap();
        let entries = reader.read_dir(nid, &inode).unwrap();
        nid = entries
            .into_iter()
            .find(|entry| entry.name == name.as_encoded_bytes())
            .unwrap_or_else(|| panic!("missing path component {name:?}"))
            .nid;
    }
    nid
}

fn staging_writer_options(output: &Path) -> IncrementalWriterOptions {
    let mut options = IncrementalWriterOptions::new(output.to_path_buf());
    options.chunk_size = EROFS_BLOCK_SIZE;
    options.chunk_group_min_size = EROFS_BLOCK_SIZE * 2;
    options
}

fn local_config(blob_dir: &Path, cache_dir: &Path) -> Config {
    serde_yaml::from_str::<Config>(&format!(
        "backend:\n  type: local\n  config:\n    dir: {}\nstorage:\n  dir: {}\nprefetch:\n  scope: none\n",
        blob_dir.display(),
        cache_dir.display(),
    ))
    .unwrap()
}

fn try_pack_staging<W: Write>(
    output: &Path,
    sink: W,
    options: PackOptions,
) -> nydus_error::Result<()> {
    StagingLayout::open(output)?.pack(sink, options)
}

fn inspect_pack_outcome(output: &Path, stream: &[u8]) -> PackOutcome {
    assert!(!output.join(StagingLayout::IMAGE_MANIFEST).exists());
    let slot_count = |name: &str| {
        ErofsReader::open_metadata_only(&output.join(name))
            .unwrap()
            .blob_infos()
            .unwrap()
            .len()
    };
    let pruned = slot_count(StagingLayout::IMAGE_BOOTSTRAP) < slot_count(StagingLayout::BOOTSTRAP);
    if stream.is_empty() {
        return PackOutcome {
            pruned,
            compacted: false,
            blob_digest: None,
            blob_size: None,
        };
    }

    let digest = hex::encode(Sha256::digest(stream));
    let source = fs::metadata(output.join(StagingLayout::DATA)).unwrap();
    let decoded = fs::metadata(output.join(format!("{digest}.blob.data"))).unwrap();
    PackOutcome {
        pruned,
        compacted: source.ino() != decoded.ino(),
        blob_digest: Some(digest),
        blob_size: Some(stream.len() as u64),
    }
}

fn pack_staging_with_options(output: &Path, options: PackOptions) -> (PackOutcome, Vec<u8>) {
    let mut stream = Vec::new();
    try_pack_staging(output, &mut stream, options).unwrap();
    let outcome = inspect_pack_outcome(output, &stream);
    (outcome, stream)
}

fn pack_staging_and_save_blob(output: &Path) -> PackOutcome {
    let (outcome, stream) = pack_staging_with_options(output, PackOptions::default());
    if let Some(digest) = outcome.blob_digest.as_deref() {
        assert!(!output.join(digest).exists());
        assert_eq!(Some(stream.len() as u64), outcome.blob_size);
        fs::write(output.join(digest), &stream).unwrap();
        assert!(output.join(format!("{digest}.blob.meta")).exists());
    } else {
        assert!(stream.is_empty());
    }
    outcome
}

fn snapshot_staging_inputs(output: &Path) -> Vec<Vec<u8>> {
    STAGING_INPUT_FILES
        .iter()
        .map(|name| fs::read(output.join(name)).unwrap())
        .collect()
}

fn assert_staging_files_unchanged(output: &Path, before: &[Vec<u8>]) {
    for (name, original) in STAGING_INPUT_FILES.iter().zip(before) {
        assert_eq!(&fs::read(output.join(name)).unwrap(), original, "{name}");
    }
}

fn assert_no_nydus_temp_files(output: &Path) {
    let leaked: Vec<_> = fs::read_dir(output)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.starts_with(".nydus-").then_some(name)
        })
        .collect();
    assert!(leaked.is_empty(), "leaked temporary files: {leaked:?}");
}

fn assert_packed_image_file(output: &Path, path: &str, expected: &[u8]) {
    let backend = Arc::new(Local::new(output.to_path_buf(), Arc::new(Metrics::new())));
    let reader = ErofsReader::open_bootstrap(
        &output.join(StagingLayout::IMAGE_BOOTSTRAP),
        backend,
        None,
        None,
        CacheOptions::default(),
    )
    .unwrap();
    let nid = find_path(&reader, path);
    let inode = reader.inode(nid).unwrap();
    assert_eq!(inode.size(), expected.len() as u64);
    assert_eq!(
        reader
            .read_file_data(nid, &inode, 0, expected.len() as u32)
            .unwrap(),
        expected
    );
}

fn retain_prune_parent_device(staging_boot: &Path, parent: &Path, evidence: &Path) {
    let sb_at = EROFS_SUPER_OFFSET as usize;

    let parent_reader = ErofsReader::open_metadata_only(parent).unwrap();
    let parent_infos = parent_reader.blob_infos().unwrap();
    assert_eq!(parent_infos.len(), 1);
    let parent_bytes = fs::read(parent).unwrap();
    let parent_sb = ErofsSuperblock::from_bytes(&parent_bytes[sb_at..]).unwrap();
    let parent_at = usize::from(parent_sb.devt_slotoff()) * EROFS_DEVICESLOT_SIZE;
    let parent_slot = *ErofsDeviceSlot::from_bytes(&parent_bytes[parent_at..]).unwrap();

    let mut bytes = fs::read(staging_boot).unwrap();
    let mut sb = *ErofsSuperblock::from_bytes(&bytes[sb_at..]).unwrap();
    assert_eq!(
        sb.extra_devices(),
        1,
        "fixture requires a fresh full staging bootstrap"
    );
    let at = usize::from(sb.devt_slotoff()) * EROFS_DEVICESLOT_SIZE;
    let end = at + 2 * EROFS_DEVICESLOT_SIZE;
    assert!(end <= sb.meta_blkaddr() as usize * BLOCK_SIZE);
    assert!(bytes[at + EROFS_DEVICESLOT_SIZE..end]
        .iter()
        .all(|b| *b == 0));

    let current_slot = *ErofsDeviceSlot::from_bytes(&bytes[at..]).unwrap();
    sb.extra_devices = 2u16.to_le_bytes();
    bytes[sb_at..sb_at + sb.as_bytes().len()].copy_from_slice(sb.as_bytes());
    patch_device_slots(&mut bytes, &[current_slot, parent_slot]).unwrap();

    let temporary = staging_boot.with_extension("prune.tmp");
    fs::write(&temporary, bytes).unwrap();
    fs::rename(temporary, staging_boot).unwrap();
    assert_eq!(
        ErofsReader::open_metadata_only(staging_boot)
            .unwrap()
            .blob_infos()
            .unwrap()
            .len(),
        2
    );
    fs::write(
        evidence,
        serde_json::to_vec(&serde_json::json!({
            "removed_blobs": [hex::encode(parent_infos[0].blob_id)],
            "before_device_count": 2,
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "node-side fixture for the decoded-cache prune E2E"]
fn staging_layout_prune_e2e_fixture() {
    let Some(staging_boot) = std::env::var_os("NYDUS_PRUNE_STAGING_BOOT") else {
        assert!(
            std::env::var_os("NYDUS_PRUNE_PARENT").is_none()
                && std::env::var_os("NYDUS_PRUNE_EVIDENCE").is_none(),
            "staging bootstrap path is required when configuring the prune fixture"
        );
        return;
    };
    let parent = std::env::var_os("NYDUS_PRUNE_PARENT").expect("published parent bootstrap path");
    let evidence = std::env::var_os("NYDUS_PRUNE_EVIDENCE").expect("fixture evidence path");
    retain_prune_parent_device(
        Path::new(&staging_boot),
        Path::new(&parent),
        Path::new(&evidence),
    );
}

fn run_prune_fixture(
    staging_boot: Option<&Path>,
    parent: Option<&Path>,
    evidence: Option<&Path>,
) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([
        "--include-ignored",
        "--exact",
        "staging_layout::staging_layout_prune_e2e_fixture",
    ]);
    for (name, path) in [
        ("NYDUS_PRUNE_STAGING_BOOT", staging_boot),
        ("NYDUS_PRUNE_PARENT", parent),
        ("NYDUS_PRUNE_EVIDENCE", evidence),
    ] {
        command.env_remove(name);
        if let Some(path) = path {
            command.env(name, path);
        }
    }
    command.output().unwrap()
}

fn patch_aliased_and_flattened_chunks(boot: &Path, flatten_parent_devices: bool) {
    let reader = ErofsReader::open_metadata_only(boot).unwrap();
    let memory_nid = find_path(&reader, "memory");
    let memory_inode = reader.inode(memory_nid).unwrap();
    let memory_entries = reader
        .read_chunk_index_entries(memory_nid, &memory_inode)
        .unwrap();
    let blob_infos = reader.blob_infos().unwrap();

    let mut next_mapping = fs::metadata(boot)
        .unwrap()
        .len()
        .div_ceil(u64::from(EROFS_BLOCK_SIZE))
        + 1;
    let mappings: Vec<_> = blob_infos
        .iter()
        .map(|info| {
            let start = next_mapping;
            next_mapping += info.blocks;
            start
        })
        .collect();
    let flatten = |mut entry: ErofsChunkAddr| {
        if flatten_parent_devices && !entry.is_hole() && entry.device_id > 0 {
            let info = &blob_infos[usize::from(entry.device_id) - 1];
            if info.blob_id != StagingLayout::BLOB_ID {
                entry.blkaddr += mappings[usize::from(entry.device_id) - 1];
                entry.device_id = 0;
            }
        }
        entry
    };

    let source = flatten(memory_entries[0]);
    let alias_nid = find_path(&reader, "alias");
    let alias_inode = reader.inode(alias_nid).unwrap();
    let alias_offset = reader.superblock().meta_blkaddr() as usize * BLOCK_SIZE
        + alias_nid as usize * EROFS_SLOTSIZE as usize
        + (alias_inode.header_size() + alias_inode.xattr_size())
            .next_multiple_of(EROFS_CHUNK_INDEX_SIZE);
    let mut bytes = fs::read(boot).unwrap();

    if flatten_parent_devices {
        let base = reader.superblock().devt_slotoff() as usize * EROFS_DEVICESLOT_SIZE;
        for (index, info) in blob_infos.iter().enumerate() {
            if info.blob_id != StagingLayout::BLOB_ID {
                let slot = ErofsDeviceSlot::with_blob_id_and_mapped_blkaddr(
                    info.blocks,
                    &info.blob_id,
                    mappings[index],
                )
                .unwrap();
                let start = base + index * EROFS_DEVICESLOT_SIZE;
                bytes[start..start + EROFS_DEVICESLOT_SIZE].copy_from_slice(slot.as_bytes());
            }
        }
    }

    let memory_base = reader.superblock().meta_blkaddr() as usize * BLOCK_SIZE
        + memory_nid as usize * EROFS_SLOTSIZE as usize
        + (memory_inode.header_size() + memory_inode.xattr_size())
            .next_multiple_of(EROFS_CHUNK_INDEX_SIZE);
    for (index, entry) in memory_entries.into_iter().enumerate() {
        let start = memory_base + index * EROFS_CHUNK_INDEX_SIZE;
        bytes[start..start + EROFS_CHUNK_INDEX_SIZE]
            .copy_from_slice(ErofsChunkIndex::new(flatten(entry)).unwrap().as_bytes());
    }
    bytes[alias_offset..alias_offset + EROFS_CHUNK_INDEX_SIZE]
        .copy_from_slice(ErofsChunkIndex::new(source).unwrap().as_bytes());
    fs::write(boot, bytes).unwrap();
}

fn poison_warm_parent_groups(output: &Path, cache_dir: &Path, boot: &Path, warmth: CacheWarmth) {
    let reader = ErofsReader::open_metadata_only(boot).unwrap();
    for info in reader.blob_infos().unwrap() {
        if info.blob_id == StagingLayout::BLOB_ID {
            continue;
        }
        let id = hex::encode(info.blob_id);
        let metadata = BlobMetadata::from_path(&cache_dir.join(format!("{id}.blob.meta"))).unwrap();
        let map = ChunkGroupMap::open(
            &cache_dir.join(format!("{id}.group.map")),
            metadata.chunk_group_count(),
        )
        .unwrap();
        if warmth == CacheWarmth::Partial {
            map.reset().unwrap();
        }
        let file = fs::OpenOptions::new()
            .write(true)
            .open(output.join(id))
            .unwrap();
        for group in metadata.chunk_groups() {
            if warmth == CacheWarmth::Full || group.index() % 2 == 0 {
                map.set_ready(group.index() as usize).unwrap();
                file.write_all_at(
                    &vec![0; group.compressed_size() as usize],
                    group.compressed_offset(),
                )
                .unwrap();
            }
        }
    }
}

fn setup_compaction_staging(
    output: &Path,
    parent_only: bool,
    warmth: CacheWarmth,
) -> (Vec<u8>, PathBuf) {
    let mut expected = vec![b'P'; BLOCK_SIZE * 2];
    expected.extend_from_slice(&[0; BLOCK_SIZE]);
    expected.extend_from_slice(b"short-parent-tail");

    let mut parent_options = staging_writer_options(output);
    parent_options.chunk_group_min_size = EROFS_BLOCK_SIZE;
    let mut parent = IncrementalWriter::create(parent_options).unwrap();
    parent
        .replace_file(Path::new("memory"), expected.clone())
        .unwrap();
    parent
        .replace_file(Path::new("alias"), vec![b'P'; BLOCK_SIZE])
        .unwrap();
    parent.commit().unwrap();

    let mut middle = IncrementalWriter::open_metadata_only(
        &output.join(StagingLayout::IMAGE_BOOTSTRAP),
        staging_writer_options(output),
    )
    .unwrap();
    middle
        .write_at_owned(
            Path::new("memory"),
            u64::from(EROFS_BLOCK_SIZE),
            vec![b'B'; BLOCK_SIZE],
        )
        .unwrap();
    middle.commit().unwrap();
    expected[BLOCK_SIZE..BLOCK_SIZE * 2].fill(b'B');

    let cache_dir = output.join("parent-cache");
    let warm = warmth != CacheWarmth::Cold;
    if warm {
        let core = NydusCore::new(
            &output.join(StagingLayout::IMAGE_BOOTSTRAP),
            local_config(output, &cache_dir),
            None,
        )
        .unwrap();
        assert_eq!(core.fs.open("memory").unwrap().read().unwrap(), expected);
        core.fs.open("alias").unwrap().read().unwrap();
    }

    let mut child = IncrementalWriter::open_metadata_only(
        &output.join(StagingLayout::IMAGE_BOOTSTRAP),
        staging_writer_options(output),
    )
    .unwrap();
    if !parent_only {
        child
            .write_at_owned(Path::new("memory"), 0, vec![b'U'; BLOCK_SIZE])
            .unwrap();
        expected[..BLOCK_SIZE].fill(b'U');
    }
    child.commit_staging().unwrap();

    let boot = output.join(StagingLayout::BOOTSTRAP);
    patch_aliased_and_flattened_chunks(&boot, warm);
    if warm {
        poison_warm_parent_groups(output, &cache_dir, &boot, warmth);
    }

    (expected, cache_dir)
}

#[test]
fn staging_layout_prune_fixture_requires_complete_node_inputs() {
    let absent = Path::new("missing-prune-fixture");
    let test_cases = [
        (None, None, None, true),
        (None, Some(absent), None, false),
        (Some(absent), None, Some(absent), false),
    ];

    for (staging_boot, parent, evidence, expected_success) in test_cases {
        let output = run_prune_fixture(staging_boot, parent, evidence);
        assert_eq!(
            output.status.success(),
            expected_success,
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn staging_layout_prunes_retained_parent_device() {
    let temp = tempdir().unwrap();
    let parent = temp.path().join("parent");
    let child = temp.path().join("child");

    let mut writer = IncrementalWriter::create(staging_writer_options(&parent)).unwrap();
    writer
        .replace_file(Path::new("data"), vec![1; BLOCK_SIZE * 2])
        .unwrap();
    writer.commit().unwrap();

    let mut writer = IncrementalWriter::create(staging_writer_options(&child)).unwrap();
    writer
        .replace_file(Path::new("data"), vec![2; BLOCK_SIZE * 2])
        .unwrap();
    writer.commit_staging().unwrap();

    let fixture = run_prune_fixture(
        Some(&child.join(StagingLayout::BOOTSTRAP)),
        Some(&parent.join(StagingLayout::IMAGE_BOOTSTRAP)),
        Some(&child.join("fixture.json")),
    );
    assert!(
        fixture.status.success(),
        "{}",
        String::from_utf8_lossy(&fixture.stdout)
    );

    let original = fs::read(child.join(StagingLayout::BOOTSTRAP)).unwrap();
    let (outcome, _) = pack_staging_with_options(
        &child,
        PackOptions {
            compressor: None,
            prune_blobs: true,
            compact_max_blobs: 2,
            config: None,
        },
    );
    assert!(outcome.pruned);
    assert!(!outcome.compacted);
    assert_eq!(
        ErofsReader::open_metadata_only(&child.join(StagingLayout::IMAGE_BOOTSTRAP))
            .unwrap()
            .blob_infos()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        fs::read(child.join(StagingLayout::BOOTSTRAP)).unwrap(),
        original
    );
}

#[test]
fn staging_layout_default_file_and_failure_cleanup() {
    for fail in [false, true] {
        let temp = tempdir().unwrap();
        let output = temp.path();
        let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        writer
            .replace_file(Path::new("payload"), vec![42; BLOCK_SIZE + 1])
            .unwrap();
        if fail {
            fs::create_dir(output.join(StagingLayout::BOOTSTRAP)).unwrap();
        }

        let result = writer.commit_staging();
        assert_eq!(result.is_err(), fail);
        assert_no_nydus_temp_files(output);
        if fail {
            assert!(!output.join(StagingLayout::DATA).exists());
            assert!(!output.join(StagingLayout::META).exists());
            continue;
        }

        let data = fs::read(output.join(StagingLayout::DATA)).unwrap();
        assert_eq!(data.len(), BLOCK_SIZE * 2);
        assert_eq!(&data[..BLOCK_SIZE + 1], &vec![42; BLOCK_SIZE + 1]);
        assert!(data[BLOCK_SIZE + 1..].iter().all(|byte| *byte == 0));

        let file = fs::File::open(output.join(StagingLayout::DATA)).unwrap();
        let outcome = pack_staging_and_save_blob(output);
        let id = outcome.blob_digest.as_deref().unwrap();
        assert_eq!(
            file.metadata().unwrap().ino(),
            fs::metadata(output.join(format!("{id}.blob.data")))
                .unwrap()
                .ino()
        );

        let duplicate = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        let meta = fs::read(output.join(StagingLayout::META)).unwrap();
        assert!(duplicate.commit_staging().is_err());
        assert_eq!(fs::read(output.join(StagingLayout::META)).unwrap(), meta);
        assert_packed_image_file(output, "payload", &vec![42; BLOCK_SIZE + 1]);
    }
}

#[test]
fn staging_layout_respects_recorded_and_overridden_compressor() {
    let compressors = [
        BlobMetadataCompressor::None,
        BlobMetadataCompressor::Zstd,
        BlobMetadataCompressor::Lz4Block,
    ];
    let cases: Vec<_> = compressors
        .into_iter()
        .map(|codec| (codec, None))
        .chain([(
            BlobMetadataCompressor::None,
            Some(BlobMetadataCompressor::Zstd),
        )])
        .collect();

    for compact in [false, true] {
        for &(recorded, override_to) in &cases {
            let temp = tempdir().unwrap();
            let output = temp.path();

            let mut options = staging_writer_options(output);
            options.compressor = recorded;
            let mut parent = IncrementalWriter::create(options).unwrap();
            let parent_bytes = vec![b'P'; BLOCK_SIZE * 2];
            parent
                .replace_file(Path::new("parent"), parent_bytes.clone())
                .unwrap();
            parent.commit().unwrap();

            let mut options = staging_writer_options(output);
            options.compressor = recorded;
            let mut child = IncrementalWriter::open_metadata_only(
                &output.join(StagingLayout::IMAGE_BOOTSTRAP),
                options,
            )
            .unwrap();
            let upper_bytes = vec![b'U'; BLOCK_SIZE * 2];
            child
                .replace_file(Path::new("upper"), upper_bytes.clone())
                .unwrap();
            child.commit_staging().unwrap();

            let before = snapshot_staging_inputs(output);
            let (outcome, stream) = pack_staging_with_options(
                output,
                PackOptions {
                    compressor: override_to,
                    compact_max_blobs: usize::from(compact),
                    config: Some(local_config(output, &output.join("source-cache"))),
                    ..Default::default()
                },
            );
            assert_eq!(outcome.compacted, compact);
            let digest = outcome.blob_digest.as_deref().unwrap();
            let metadata =
                BlobMetadata::from_path(&output.join(format!("{digest}.blob.meta"))).unwrap();
            assert_eq!(metadata.compressor(), override_to.unwrap_or(recorded));

            fs::write(output.join(digest), stream).unwrap();
            assert_packed_image_file(output, "parent", &parent_bytes);
            assert_packed_image_file(output, "upper", &upper_bytes);
            assert_staging_files_unchanged(output, &before);
        }
    }
}

#[test]
fn staging_layout_retry_protects_sidecar_and_preserves_publication_marker() {
    for compact in [false, true] {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let mut parent = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        parent
            .replace_file(Path::new("keep"), b"parent".to_vec())
            .unwrap();
        parent.commit().unwrap();

        let mut child = IncrementalWriter::open_metadata_only(
            &output.join(StagingLayout::IMAGE_BOOTSTRAP),
            staging_writer_options(output),
        )
        .unwrap();
        child
            .replace_file(Path::new("upper"), b"upper".to_vec())
            .unwrap();
        child.commit_staging().unwrap();

        let options = || PackOptions {
            compressor: None,
            compact_max_blobs: usize::from(compact),
            prune_blobs: false,
            config: Some(local_config(output, &output.join("source-cache"))),
        };
        let (outcome, _) = pack_staging_with_options(output, options());
        let digest = outcome.blob_digest.as_deref().unwrap();
        let sidecar = output.join(format!("{digest}.blob.meta"));
        let original_sidecar = fs::read(&sidecar).unwrap();
        let imported = output.join("imported.blob.meta");
        fs::hard_link(&sidecar, &imported).unwrap();
        fs::write(&imported, b"old-sidecar-sentinel").unwrap();
        let old_inode = fs::metadata(&imported).unwrap().ino();

        pack_staging_with_options(output, options());
        assert_ne!(fs::metadata(&sidecar).unwrap().ino(), old_inode);
        assert_eq!(fs::read(&imported).unwrap(), b"old-sidecar-sentinel");
        assert_eq!(fs::read(&sidecar).unwrap(), original_sidecar);

        let marker = output.join(StagingLayout::IMAGE_MANIFEST);
        let old_boot = fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        let published_bytes = br#"{"schemaVersion":2}"#.to_vec();
        fs::write(&marker, &published_bytes).unwrap();

        let mut rejected = Vec::new();
        assert!(try_pack_staging(output, &mut rejected, options()).is_err());
        assert!(rejected.is_empty());
        assert_eq!(fs::read(&marker).unwrap(), published_bytes);
        assert_eq!(
            fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap(),
            old_boot
        );
        fs::remove_file(&marker).unwrap();

        fs::remove_file(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        fs::create_dir(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        assert!(try_pack_staging(output, io::sink(), options()).is_err());
        assert!(!marker.is_file());
        assert!(fs::read(&marker).is_err());
        assert_eq!(fs::read(&imported).unwrap(), b"old-sidecar-sentinel");
        assert_no_nydus_temp_files(output);
    }
}

#[test]
fn staging_layout_prunes_before_limit_without_parent_backend() {
    for upper in [false, true] {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let mut parent = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        parent
            .replace_file(Path::new("data"), vec![b'A'; BLOCK_SIZE])
            .unwrap();
        parent.commit().unwrap();

        let mut child = IncrementalWriter::open_metadata_only(
            &output.join(StagingLayout::IMAGE_BOOTSTRAP),
            staging_writer_options(output),
        )
        .unwrap();
        child
            .replace_file(Path::new("data"), b"replacement-tail".to_vec())
            .unwrap();
        if !upper {
            child.commit().unwrap();
            child = IncrementalWriter::open_metadata_only(
                &output.join(StagingLayout::IMAGE_BOOTSTRAP),
                staging_writer_options(output),
            )
            .unwrap();
        }
        child.commit_staging().unwrap();

        let before = snapshot_staging_inputs(output);
        let unused_cache = output.join("must-not-open-cache");
        let (outcome, stream) = pack_staging_with_options(
            output,
            PackOptions {
                compressor: None,
                prune_blobs: true,
                compact_max_blobs: 1,
                config: Some(local_config(&output.join("missing-backend"), &unused_cache)),
            },
        );
        assert!(outcome.pruned);
        assert!(!outcome.compacted);
        assert!(!unused_cache.exists());

        let reader =
            ErofsReader::open_metadata_only(&output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        assert_eq!(reader.blob_infos().unwrap().len(), 1);
        if upper {
            let digest = outcome.blob_digest.as_deref().unwrap();
            fs::write(output.join(digest), stream).unwrap();
        } else {
            assert!(stream.is_empty());
            assert!(outcome.blob_digest.is_none());
        }
        assert_packed_image_file(output, "data", b"replacement-tail");
        assert_staging_files_unchanged(output, &before);
    }
}

#[test]
fn staging_layout_compaction_rejects_missing_storage_dir_and_sink_failure() {
    let temp = tempdir().unwrap();
    let output = temp.path();
    let (_, cache_dir) = setup_compaction_staging(output, false, CacheWarmth::Cold);

    let mut invalid_config = local_config(output, &cache_dir);
    invalid_config.storage.dir = None;
    let mut rejected_stream = Vec::new();
    let err = try_pack_staging(
        output,
        &mut rejected_stream,
        PackOptions {
            compressor: None,
            prune_blobs: true,
            compact_max_blobs: 1,
            config: Some(invalid_config),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("storage.dir"));
    assert!(rejected_stream.is_empty());

    let previous_boot = fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
    assert!(try_pack_staging(
        output,
        FailingSink,
        PackOptions {
            compressor: None,
            prune_blobs: true,
            compact_max_blobs: 1,
            config: Some(local_config(output, &output.join("compact-source-cache"))),
        },
    )
    .is_err());
    assert_eq!(
        fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap(),
        previous_boot
    );
    assert!(!output.join(StagingLayout::IMAGE_MANIFEST).exists());
    assert_no_nydus_temp_files(output);
}

#[test]
fn staging_layout_compacts_parent_upper_alias_holes_and_tails() {
    for parent_only in [false, true] {
        for warmth in [CacheWarmth::Cold, CacheWarmth::Partial, CacheWarmth::Full] {
            let warm = warmth != CacheWarmth::Cold;
            let temp = tempdir().unwrap();
            let output = temp.path();
            let (expected, cache_dir) = setup_compaction_staging(output, parent_only, warmth);
            let before = snapshot_staging_inputs(output);

            let reader_cache = if warm {
                cache_dir.clone()
            } else {
                output.join("compact-source-cache")
            };
            let options = || PackOptions {
                compressor: None,
                prune_blobs: true,
                compact_max_blobs: 1,
                config: Some(local_config(output, &reader_cache)),
            };

            let (outcome, stream) = pack_staging_with_options(output, options());
            assert_eq!(output.join("compact-source-cache").exists(), !warm);
            assert!(outcome.compacted);
            let digest = outcome.blob_digest.as_deref().unwrap();
            assert!(!output.join(digest).exists());
            assert_eq!(Some(stream.len() as u64), outcome.blob_size);
            fs::write(output.join(digest), &stream).unwrap();

            assert_packed_image_file(output, "memory", &expected);
            assert_packed_image_file(output, "alias", &expected[..BLOCK_SIZE]);

            let reader =
                ErofsReader::open_metadata_only(&output.join(StagingLayout::IMAGE_BOOTSTRAP))
                    .unwrap();
            assert_eq!(reader.blob_infos().unwrap().len(), 1);
            let nid = find_path(&reader, "memory");
            let entries = reader
                .read_chunk_index_entries(nid, &reader.inode(nid).unwrap())
                .unwrap();
            assert!(entries[2].is_hole());

            let decoded = output.join(format!("{digest}.blob.data"));
            let metadata =
                BlobMetadata::from_path(&output.join(format!("{digest}.blob.meta"))).unwrap();
            let cache_bytes = fs::read(&decoded).unwrap();
            assert_eq!(
                cache_bytes.len() as u64,
                reader.blob_infos().unwrap()[0].blocks * u64::from(EROFS_BLOCK_SIZE)
            );
            for (index, entry) in entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| !entry.is_hole())
            {
                let start = index * BLOCK_SIZE;
                let end = (start + BLOCK_SIZE).min(expected.len());
                let cached = entry.blkaddr as usize * BLOCK_SIZE;
                assert_eq!(
                    &cache_bytes[cached..cached + end - start],
                    &expected[start..end]
                );
                assert!(cache_bytes[cached + end - start..cached + BLOCK_SIZE]
                    .iter()
                    .all(|byte| *byte == 0));
            }

            let alias = find_path(&reader, "alias");
            assert_eq!(
                reader
                    .read_chunk_index_entries(alias, &reader.inode(alias).unwrap())
                    .unwrap()[0]
                    .blkaddr,
                entries[0].blkaddr
            );

            fs::hard_link(&decoded, output.join("imported-cache.data")).unwrap();
            let old_inode = fs::metadata(&decoded).unwrap().ino();
            let (_, retry_stream) = pack_staging_with_options(output, options());
            assert_eq!(retry_stream, stream);
            assert_ne!(fs::metadata(&decoded).unwrap().ino(), old_inode);
            assert_eq!(
                fs::read(output.join("imported-cache.data")).unwrap(),
                cache_bytes
            );
            assert_eq!(fs::read(&decoded).unwrap(), cache_bytes);

            let map = ChunkGroupMap::open(
                &output.join(format!("{digest}.group.map")),
                metadata.chunk_group_count(),
            )
            .unwrap();
            assert!(map.is_all_ready());
            assert_staging_files_unchanged(output, &before);
            assert_no_nydus_temp_files(output);
        }
    }
}

#[test]
fn staging_layout_packs_exact_staged_groups_without_rewrite() {
    for compressor in [
        BlobMetadataCompressor::Zstd,
        BlobMetadataCompressor::Lz4Block,
        BlobMetadataCompressor::None,
    ] {
        for digester in [None, Some(BlobMetadataDigester::Blake3)] {
            let temp = tempdir().unwrap();
            let output = temp.path();

            let mut options = staging_writer_options(output);
            options.compressor = compressor;
            options.digester = digester;
            let mut writer = IncrementalWriter::create(options).unwrap();
            let mut memory = vec![0; BLOCK_SIZE];
            memory.extend(vec![b'M'; BLOCK_SIZE]);
            memory.extend_from_slice(b"unaligned-tail");
            writer
                .replace_file(Path::new("memory.bin"), memory.clone())
                .unwrap();
            writer
                .replace_file(Path::new("state.json"), b"state".to_vec())
                .unwrap();
            writer.commit_staging().unwrap();

            assert!(!output.join(StagingLayout::IMAGE_BOOTSTRAP).exists());
            let meta: serde_json::Value =
                serde_json::from_slice(&fs::read(output.join(StagingLayout::META)).unwrap())
                    .unwrap();
            assert!(meta.get("device_index").is_none());
            assert_eq!(meta["compressor"], compressor.to_string());

            let before = snapshot_staging_inputs(output);
            let inode_before = fs::metadata(output.join(StagingLayout::DATA))
                .unwrap()
                .ino();
            let outcome = pack_staging_and_save_blob(output);
            let digest = outcome.blob_digest.as_deref().unwrap();
            assert_eq!(
                BlobMetadata::from_path(&output.join(format!("{digest}.blob.meta")))
                    .unwrap()
                    .chunk_group_count(),
                meta["chunk_groups"].as_array().unwrap().len()
            );
            assert_staging_files_unchanged(output, &before);
            assert_eq!(
                fs::metadata(output.join(StagingLayout::DATA))
                    .unwrap()
                    .ino(),
                inode_before
            );
            assert_packed_image_file(output, "memory.bin", &memory);
            assert_packed_image_file(output, "state.json", b"state");
        }
    }
}

#[test]
fn staging_layout_uuid_uses_final_blob_digest() {
    let pack = |byte| {
        let temp = tempdir().unwrap();
        let output = temp.path();
        let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        writer
            .replace_file(Path::new("memory.bin"), vec![byte; BLOCK_SIZE])
            .unwrap();
        writer.commit_staging().unwrap();
        let provisional = fs::read(output.join(StagingLayout::BOOTSTRAP)).unwrap();
        let outcome = pack_staging_and_save_blob(output);
        let packed = fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        let uuid = ErofsSuperblock::from_bytes(&packed[EROFS_SUPER_OFFSET as usize..])
            .unwrap()
            .uuid;
        (provisional, outcome.blob_digest, uuid)
    };

    let first = pack(0x5a);
    let different = pack(0xa5);
    let repeated = pack(0x5a);
    assert_eq!(first.0, different.0, "same provisional bootstrap");
    assert_ne!(first.1, different.1, "different packed blobs");
    assert_ne!(first.2, different.2, "different final image UUIDs");
    assert_eq!(first, repeated, "packing is deterministic");
}

#[test]
fn staging_layout_writes_full_memory_chunks() {
    let temp = tempdir().unwrap();
    let output = temp.path();
    let mut options = IncrementalWriterOptions::new(output.to_path_buf());
    options.chunk_size = 2 * 1024 * 1024;
    options.chunk_group_min_size = options.chunk_size;
    let memory = vec![42; options.chunk_size as usize];

    let mut writer = IncrementalWriter::create(options).unwrap();
    writer
        .create_file(
            Path::new("memory"),
            memory.len() as u64,
            CreateFileOptions::default(),
        )
        .unwrap();
    // SAFETY: memory remains immutable and live until commit_staging returns.
    unsafe {
        writer
            .write_memory_range(
                Path::new("memory"),
                0,
                NonNull::new(memory.as_ptr() as *mut u8).unwrap(),
                memory.len(),
            )
            .unwrap();
    }
    writer.commit_staging().unwrap();

    pack_staging_and_save_blob(output);
    assert_packed_image_file(output, "memory", &memory);
}

#[test]
fn staging_layout_handles_parent_zero_partial_and_new_file() {
    let temp = tempdir().unwrap();
    let output = temp.path();

    let mut parent = IncrementalWriter::create(staging_writer_options(output)).unwrap();
    parent
        .replace_file(Path::new("memory.bin"), vec![b'P'; BLOCK_SIZE * 2])
        .unwrap();
    parent
        .replace_file(Path::new("keep"), b"parent-kept".to_vec())
        .unwrap();
    parent.commit().unwrap();

    let core = NydusCore::new(
        &output.join(StagingLayout::IMAGE_BOOTSTRAP),
        local_config(output, &output.join("cache")),
        None,
    )
    .unwrap();
    let mut child = core.writer(staging_writer_options(output)).unwrap();
    child
        .write_at(Path::new("memory.bin"), 0, &vec![0; BLOCK_SIZE])
        .unwrap();
    child
        .write_at(
            Path::new("memory.bin"),
            u64::from(EROFS_BLOCK_SIZE) + 5,
            b"patch",
        )
        .unwrap();
    child
        .replace_file(Path::new("new"), b"new-file".to_vec())
        .unwrap();
    child.commit_staging().unwrap();

    pack_staging_and_save_blob(output);
    let mut expected = vec![0; BLOCK_SIZE];
    expected.extend(vec![b'P'; BLOCK_SIZE]);
    expected[BLOCK_SIZE + 5..BLOCK_SIZE + 10].copy_from_slice(b"patch");
    assert_packed_image_file(output, "memory.bin", &expected);
    assert_packed_image_file(output, "keep", b"parent-kept");
    assert_packed_image_file(output, "new", b"new-file");
}

#[test]
fn staging_layout_handles_empty_upper_and_parent_only() {
    let test_cases = [
        (false, false, 0),
        (false, true, 0),
        (false, false, 2),
        (true, false, 0),
        (true, true, 0),
        (true, false, 2),
    ];

    for (has_parent, prune_blobs, compact_max_blobs) in test_cases {
        let temp = tempdir().unwrap();
        let output = temp.path();

        let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
        if has_parent {
            writer
                .replace_file(Path::new("keep"), b"keep".to_vec())
                .unwrap();
            writer.commit().unwrap();
            writer = IncrementalWriter::open_metadata_only(
                &output.join(StagingLayout::IMAGE_BOOTSTRAP),
                staging_writer_options(output),
            )
            .unwrap();
        }
        writer
            .replace_file(Path::new("zero"), vec![0; BLOCK_SIZE])
            .unwrap();
        writer.commit_staging().unwrap();

        let (outcome, stream) = pack_staging_with_options(
            output,
            PackOptions {
                prune_blobs,
                compact_max_blobs,
                ..Default::default()
            },
        );
        assert_eq!(outcome.blob_digest.is_none(), has_parent);
        assert_eq!(stream.is_empty(), has_parent);

        let reader =
            ErofsReader::open_metadata_only(&output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
        let blobs = reader.blob_infos().unwrap();
        assert_eq!(blobs.len(), 1);
        if let Some(digest) = outcome.blob_digest.as_deref() {
            assert_eq!(hex::encode(blobs[0].blob_id), digest);
            fs::write(output.join(digest), &stream).unwrap();
        }
        assert_packed_image_file(output, "zero", &vec![0; BLOCK_SIZE]);
    }
}

#[test]
fn staging_layout_accepts_large_bootstrap() {
    let temp = tempdir().unwrap();
    let output = temp.path();

    let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
    writer
        .replace_file(Path::new("zero"), vec![0; BLOCK_SIZE])
        .unwrap();
    writer.commit_staging().unwrap();

    let bootstrap = output.join(StagingLayout::BOOTSTRAP);
    let original = fs::read(&bootstrap).unwrap();
    let size = 64 * 1024 * 1024 + u64::from(EROFS_BLOCK_SIZE);
    fs::OpenOptions::new()
        .write(true)
        .open(&bootstrap)
        .unwrap()
        .set_len(size)
        .unwrap();

    pack_staging_and_save_blob(output);
    let finalized = fs::read(output.join(StagingLayout::IMAGE_BOOTSTRAP)).unwrap();
    assert_eq!(finalized.len() as u64, size);
    assert!(finalized[original.len()..].iter().all(|byte| *byte == 0));
    assert_packed_image_file(output, "zero", &vec![0; BLOCK_SIZE]);
}

#[test]
fn staging_layout_rejects_invalid_meta_before_streaming() {
    let temp = tempdir().unwrap();
    let output = temp.path();

    let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
    writer
        .replace_file(
            Path::new("data"),
            [vec![b'D'; BLOCK_SIZE], vec![b'E'; BLOCK_SIZE]].concat(),
        )
        .unwrap();
    writer.commit_staging().unwrap();

    let meta_path = output.join(StagingLayout::META);
    let valid_meta = fs::read(&meta_path).unwrap();

    let mut short_group: serde_json::Value = serde_json::from_slice(&valid_meta).unwrap();
    short_group["chunk_groups"] = serde_json::json!([
        {"chunk_lengths": [EROFS_BLOCK_SIZE]},
        {"chunk_lengths": [EROFS_BLOCK_SIZE]},
    ]);
    fs::write(&meta_path, serde_json::to_vec(&short_group).unwrap()).unwrap();
    let mut stream = Vec::new();
    let err = try_pack_staging(output, &mut stream, PackOptions::default()).unwrap_err();
    assert!(err.to_string().contains("shorter than the index stride"));
    assert!(stream.is_empty());
    assert!(!output.join(StagingLayout::IMAGE_BOOTSTRAP).exists());

    for field in ["version", "chunk_size", "device_index", "compressor"] {
        let mut invalid: serde_json::Value = serde_json::from_slice(&valid_meta).unwrap();
        invalid[field] = serde_json::json!(99);
        fs::write(&meta_path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let mut stream = Vec::new();
        assert!(
            try_pack_staging(output, &mut stream, PackOptions::default()).is_err(),
            "accepted invalid field {field}"
        );
        assert!(stream.is_empty());
        assert!(!output.join(StagingLayout::IMAGE_BOOTSTRAP).exists());
    }

    let pointer_cases = [
        ("/digester", serde_json::json!("unknown")),
        ("/chunk_groups/0/chunk_lengths", serde_json::json!([])),
        ("/chunk_groups/0/chunk_lengths", serde_json::json!([0])),
        (
            "/chunk_groups/0/chunk_lengths",
            serde_json::json!([EROFS_BLOCK_SIZE * 2]),
        ),
        (
            "/chunk_groups/0/chunk_lengths",
            serde_json::json!(vec![EROFS_BLOCK_SIZE; 9]),
        ),
        (
            "/chunk_group_min_size",
            serde_json::json!(EROFS_BLOCK_SIZE - 1),
        ),
    ];
    for (pointer, value) in pointer_cases {
        let mut invalid: serde_json::Value = serde_json::from_slice(&valid_meta).unwrap();
        *invalid.pointer_mut(pointer).unwrap() = value;
        fs::write(&meta_path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let mut stream = Vec::new();
        assert!(
            try_pack_staging(output, &mut stream, PackOptions::default()).is_err(),
            "accepted invalid {pointer}"
        );
        assert!(stream.is_empty());
        assert!(!output.join(StagingLayout::IMAGE_MANIFEST).exists());
    }

    for compressor in ["lz4hc", "deflate", "zlib", "erofs-zstd", "unknown"] {
        let mut invalid: serde_json::Value = serde_json::from_slice(&valid_meta).unwrap();
        invalid["compressor"] = serde_json::json!(compressor);
        fs::write(&meta_path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        let mut stream = Vec::new();
        assert!(
            try_pack_staging(output, &mut stream, PackOptions::default()).is_err(),
            "accepted invalid compressor {compressor}"
        );
        assert!(stream.is_empty());
        assert!(!output.join(StagingLayout::IMAGE_BOOTSTRAP).exists());
    }
}

#[test]
fn staging_layout_rejects_corrupted_bootstrap_and_data_before_streaming() {
    let temp = tempdir().unwrap();
    let output = temp.path();

    let mut writer = IncrementalWriter::create(staging_writer_options(output)).unwrap();
    writer
        .replace_file(
            Path::new("data"),
            [vec![b'D'; BLOCK_SIZE], vec![b'E'; BLOCK_SIZE]].concat(),
        )
        .unwrap();
    writer.commit_staging().unwrap();

    let mut stream = Vec::new();
    fs::rename(output.join(StagingLayout::DATA), output.join("held.data")).unwrap();
    assert!(try_pack_staging(output, &mut stream, PackOptions::default()).is_err());
    fs::rename(output.join("held.data"), output.join(StagingLayout::DATA)).unwrap();
    assert!(stream.is_empty());

    let bootstrap = output.join(StagingLayout::BOOTSTRAP);
    let valid_boot = fs::read(&bootstrap).unwrap();
    for truncated in [true, false] {
        let mut invalid = valid_boot.clone();
        if truncated {
            invalid.truncate(1024);
        } else {
            invalid[1024] ^= 1;
        }
        fs::write(&bootstrap, invalid).unwrap();
        let mut stream = Vec::new();
        assert!(try_pack_staging(output, &mut stream, PackOptions::default()).is_err());
        assert!(stream.is_empty());
        assert!(!output.join(StagingLayout::IMAGE_BOOTSTRAP).exists());
    }

    fs::write(&bootstrap, valid_boot).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(output.join(StagingLayout::DATA))
        .unwrap()
        .set_len(u64::from(EROFS_BLOCK_SIZE) * 2 - 1)
        .unwrap();
    assert!(try_pack_staging(output, io::sink(), PackOptions::default()).is_err());
    assert!(!output.join(StagingLayout::IMAGE_MANIFEST).exists());
}
