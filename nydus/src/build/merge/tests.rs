use super::layer::MergedDir;
use super::tree::{LayerInode, LayerStack};
use super::*;
use crate::build::{build_image, BuildImageOptions, NativeLayout};
use nydus_backend::Local;
use nydus_core::build::bootstrap::FLATTENED_BLOB_ALIGNMENT;
use nydus_core::build::inode::InodeData;
use nydus_core::reader::RawDirEntry;
use nydus_format::blob::BlobMetadataCompressor;
use nydus_format::erofs::{
    ErofsInodeExtended, ErofsSuperblock, XattrEntry, ZErofsCompressor, EROFS_BLOCK_SIZE,
    EROFS_FT_DIR, EROFS_FT_REG_FILE, EROFS_FT_SYMLINK, EROFS_INODE_COMPRESSED_FULL,
    EROFS_SUPER_OFFSET, Z_EROFS_MAP_HEADER_SIZE,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::Arc;

const OPAQUE: &str = ".wh..wh..opq";

fn build_dir_layer(
    directory: &Path,
    name: &str,
    layout: Option<NativeLayout>,
    files: &[(&str, &[u8])],
) -> PathBuf {
    let source = directory.join(name);
    fs::create_dir(&source).unwrap();
    for (name, contents) in files {
        fs::write(source.join(name), contents).unwrap();
    }
    let mut options = BuildImageOptions::new(
        source,
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap();
    if let Some(layout) = layout {
        options = options.with_native(layout, 0).unwrap();
    }
    let blob = directory.join(format!("{name}.blob"));
    let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
    let path = directory.join(hex::encode(image.full_blob_digest));
    fs::rename(blob, &path).unwrap();
    path
}

fn build_merge_layer(
    directory: &Path,
    name: &str,
    algorithm: Option<ZErofsCompressor>,
    files: &[(&str, &[u8])],
) -> PathBuf {
    build_dir_layer(
        directory,
        name,
        algorithm.map(NativeLayout::Compressed),
        files,
    )
}

fn assert_merge_rejected(sources: &[PathBuf], expected_substr: &str) {
    let mut output = b"unchanged".to_vec();
    let error = merge_image(sources, WhiteoutSpec::Oci, &mut output).unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
    let message = error.to_string();
    assert!(message.contains(expected_substr), "{message}");
    assert!(
        message.contains(&sources[0].display().to_string()),
        "{message}"
    );
    assert!(
        message.contains(&sources[1].display().to_string()),
        "{message}"
    );
    assert_eq!(output, b"unchanged");
}

fn assert_mixed_packed_algorithms_rejected(reverse: bool) {
    let directory = tempfile::tempdir().unwrap();
    let mut sources = [
        build_merge_layer(
            directory.path(),
            "lz4",
            Some(ZErofsCompressor::Lz4),
            &[("lower", &vec![b'a'; 8193])],
        ),
        build_merge_layer(
            directory.path(),
            "zstd",
            Some(ZErofsCompressor::Zstd),
            &[("upper", &vec![b'b'; 8193])],
        ),
    ];
    for source in &sources {
        let reader = ErofsReader::open_metadata_only(source).unwrap();
        assert!(reader.superblock().packed_nid().is_some());
    }
    if reverse {
        sources.reverse();
    }
    assert_merge_rejected(&sources, "packed inode compression algorithms");
}

#[test]
fn merge_rejects_mixed_packed_algorithms_lz4_then_zstd() {
    assert_mixed_packed_algorithms_rejected(false);
}

#[test]
fn merge_rejects_mixed_packed_algorithms_zstd_then_lz4() {
    assert_mixed_packed_algorithms_rejected(true);
}

fn assert_mixed_layouts_rejected(reverse: bool) {
    for algorithm in [ZErofsCompressor::Lz4, ZErofsCompressor::Zstd] {
        let directory = tempfile::tempdir().unwrap();
        let mut sources = [
            build_merge_layer(
                directory.path(),
                "chunk",
                None,
                &[("lower", b"chunk contents")],
            ),
            build_merge_layer(
                directory.path(),
                "z",
                Some(algorithm),
                &[("upper", b"z contents")],
            ),
        ];
        if reverse {
            sources.reverse();
        }
        assert_merge_rejected(&sources, "mixed chunk-based and z_erofs layers");
    }
}

#[test]
fn merge_rejects_mixed_layouts_chunk_then_z() {
    assert_mixed_layouts_rejected(false);
}

#[test]
fn merge_rejects_mixed_layouts_z_then_chunk() {
    assert_mixed_layouts_rejected(true);
}

fn assert_same_algorithm_merge_contents(algorithm: nydus_format::erofs::ZErofsCompressor) {
    use nydus_backend::Local;
    use nydus_format::erofs::{
        Z_EROFS_LCLUSTER_INDEX_SIZE, Z_EROFS_LCLUSTER_TYPE_NONHEAD, Z_EROFS_LI_D0_CBLKCNT,
        Z_EROFS_LI_LCLUSTER_TYPE_MASK,
    };
    use std::sync::Arc;

    let directory = tempfile::tempdir().unwrap();
    let lower = [
        ("lower-fragment", vec![b'a'; 8193]),
        ("lower-fragment-2", vec![b'b'; 5007]),
        ("lower-large", vec![b'c'; 70001]),
    ];
    let upper = [
        ("upper-fragment", vec![b'd'; 4097]),
        ("upper-fragment-2", vec![b'e'; 17003]),
        ("upper-large", vec![b'f'; 98321]),
    ];
    let mut sources = Vec::new();
    for (name, files) in [("lower", &lower), ("upper", &upper)] {
        let files: Vec<_> = files
            .iter()
            .map(|(name, contents)| (*name, contents.as_slice()))
            .collect();
        sources.push(build_merge_layer(
            directory.path(),
            name,
            Some(algorithm),
            &files,
        ));
    }
    sources.insert(
        1,
        build_merge_layer(
            directory.path(),
            "empty",
            Some(algorithm),
            &[("empty-file", b"")],
        ),
    );
    let nonhead_indexes = |tail: &[u8]| {
        tail[Z_EROFS_MAP_HEADER_SIZE + 8..]
            .chunks_exact(Z_EROFS_LCLUSTER_INDEX_SIZE)
            .filter(|index| {
                u16::from_le_bytes([index[0], index[1]]) & Z_EROFS_LI_LCLUSTER_TYPE_MASK
                    == Z_EROFS_LCLUSTER_TYPE_NONHEAD
            })
            .map(|index| index.to_vec())
            .collect::<Vec<_>>()
    };
    for reverse in [false, true] {
        if reverse {
            sources.reverse();
        }
        let mut expected_packed_size = 0;
        let mut expected_nonhead = Vec::new();
        for source in &sources {
            let reader = ErofsReader::open_metadata_only(source).unwrap();
            let Some(nid) = reader.superblock().packed_nid() else {
                continue;
            };
            let inode = reader.inode(nid).unwrap();
            expected_packed_size += inode.size();
            let indexes = nonhead_indexes(reader.read_z_inode_tail(nid, &inode).unwrap());
            assert!(indexes.iter().any(|index| {
                u16::from_le_bytes([index[4], index[5]]) & Z_EROFS_LI_D0_CBLKCNT != 0
            }));
            expected_nonhead.extend(indexes);
        }
        let bootstrap = directory.path().join(format!("merged-{reverse}"));
        merge_image(
            &sources,
            WhiteoutSpec::Oci,
            &mut fs::File::create(&bootstrap).unwrap(),
        )
        .unwrap();
        let reader = ErofsReader::open_bootstrap(
            &bootstrap,
            Arc::new(Local::new(
                directory.path().to_path_buf(),
                Arc::new(nydus_core::Metrics::new()),
            )),
            Some(&directory.path().join(format!("cache-{reverse}"))),
            None,
            nydus_core::CacheOptions::default(),
        )
        .unwrap();
        let packed_nid = reader.superblock().packed_nid().unwrap();
        let packed = reader.inode(packed_nid).unwrap();
        assert_eq!(packed.size(), expected_packed_size);
        assert_eq!(
            nonhead_indexes(reader.read_z_inode_tail(packed_nid, &packed).unwrap()),
            expected_nonhead
        );
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let empty_nid = reader
            .lookup_dir_entry(root_nid, &root, b"empty-file")
            .unwrap()
            .unwrap();
        let empty_inode = reader.inode(empty_nid).unwrap();
        assert_eq!(empty_inode.size(), 0);
        assert_eq!(
            reader
                .write_file_data_to(empty_nid, &empty_inode, 0, 1, &mut Vec::new())
                .unwrap(),
            0
        );
        for (name, expected) in lower.iter().chain(&upper) {
            let nid = reader
                .lookup_dir_entry(root_nid, &root, name.as_bytes())
                .unwrap()
                .unwrap();
            let inode = reader.inode(nid).unwrap();
            for (offset, size) in [(0, expected.len()), (4091, 19)] {
                let end = expected.len().min(offset + size);
                let mut contents = Vec::new();
                let written = reader
                    .write_file_data_to(nid, &inode, offset as u64, size as u32, &mut contents)
                    .unwrap();
                assert_eq!(written, end - offset, "{algorithm}: {name}");
                assert_eq!(contents, expected[offset..end], "{algorithm}: {name}");
            }
        }
    }
}

#[test]
fn merge_same_algorithm_lz4_preserves_contents_and_packed_deltas() {
    assert_same_algorithm_merge_contents(nydus_format::erofs::ZErofsCompressor::Lz4);
}

#[test]
fn merge_same_algorithm_zstd_preserves_contents_and_packed_deltas() {
    assert_same_algorithm_merge_contents(nydus_format::erofs::ZErofsCompressor::Zstd);
}

fn entries(items: &[(&str, u8)]) -> Vec<RawDirEntry> {
    items
        .iter()
        .enumerate()
        .map(|(i, (name, file_type))| RawDirEntry {
            nid: i as u64 + 1,
            file_type: *file_type,
            name: name.as_bytes().to_vec(),
        })
        .collect()
}

fn merged_names(merged: &BTreeMap<Vec<u8>, LayerStack>) -> Vec<String> {
    merged
        .keys()
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect()
}

#[test]
fn build_merge_and_optimize_choose_epoch_from_visible_compact_candidates() {
    use crate::build::{build_image, BuildImageOptions, NativeLayout};
    use nydus_format::blob::BlobMetadataCompressor;
    use nydus_format::erofs::{ZErofsCompressor, EROFS_INODE_COMPACT_SIZE};
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;

    for algorithm in [None, Some(ZErofsCompressor::Lz4)] {
        let directory = tempfile::tempdir().unwrap();
        let lower = directory.path().join("lower");
        let upper = directory.path().join("upper");
        fs::create_dir(&lower).unwrap();
        fs::create_dir(&upper).unwrap();
        let lower_times = [
            ("a", 100, 0, 1),
            ("b", 100, 0, 1),
            ("c", 100, 0, 1),
            ("d", 200, 0, 1),
            ("e", 200, 0, 1),
            ("outlier", 0, 0, 1),
            ("precise", 100, 123_456_789, 1),
            ("linked", 1000, 0, 2),
            ("survivor", 300, 0, 1),
        ];
        let upper_times = [("a", 300, 0, 1), ("b", 300, 0, 1), ("c", 300, 0, 1)];
        let verify = |path: &Path, expected: &BTreeMap<&str, (u64, u32, u32, u32, u32)>| {
            let mut counts = BTreeMap::<u64, usize>::new();
            for &(seconds, nanoseconds, nlink, uid, gid) in expected.values() {
                if nanoseconds == 0 && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64) {
                    *counts.entry(seconds).or_default() += 1;
                }
            }
            let epoch = counts
                .into_iter()
                .min_by_key(|&(seconds, count)| (std::cmp::Reverse(count), seconds))
                .map_or(0, |(seconds, _)| seconds);
            let reader = ErofsReader::open_metadata_only(path).unwrap();
            assert_eq!(reader.superblock().epoch(), epoch, "{}", path.display());
            if BlobFooter::from_blob_path(path).is_err() {
                assert_eq!(
                    reader.superblock().blocks() * EROFS_BLOCK_SIZE as u64,
                    fs::metadata(path).unwrap().len(),
                    "{}",
                    path.display()
                );
            }
            let root_nid = reader.superblock().root_nid();
            let root = reader.inode(root_nid).unwrap();
            assert_eq!(root.mtime(epoch), 0);
            assert_eq!(root.mtime_nsec(reader.superblock().fixed_nsec()), 0);
            let mut actual = BTreeMap::new();
            for entry in reader.read_dir(root_nid, &root).unwrap() {
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                let inode = reader.inode(entry.nid).unwrap();
                let name = String::from_utf8(entry.name).unwrap();
                let &(seconds, nanoseconds, nlink, uid, gid) = expected.get(name.as_str()).unwrap();
                assert_eq!(inode.mtime(epoch), seconds);
                assert_eq!(
                    inode.mtime_nsec(reader.superblock().fixed_nsec()),
                    nanoseconds
                );
                assert_eq!(inode.nlink(), nlink);
                assert_eq!(inode.uid(), uid);
                assert_eq!(inode.gid(), gid);
                assert_eq!(
                    inode.header_size() == EROFS_INODE_COMPACT_SIZE,
                    seconds == epoch
                        && nanoseconds == 0
                        && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64),
                    "{name}"
                );
                actual.insert(name, (seconds, nanoseconds, nlink));
            }
            assert_eq!(actual.len(), expected.len());
        };
        let mut expected = BTreeMap::new();
        let mut sources = Vec::new();
        for (index, (source, times)) in [
            (&lower, lower_times.as_slice()),
            (&upper, upper_times.as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut layer_expected = BTreeMap::new();
            for &(name, seconds, nanoseconds, nlink) in times {
                let path = source.join(name);
                fs::write(&path, b"contents").unwrap();
                set_mtime(&path, seconds, nanoseconds);
                let metadata = fs::metadata(&path).unwrap();
                layer_expected.insert(
                    name,
                    (
                        seconds as u64,
                        nanoseconds as u32,
                        nlink,
                        metadata.uid(),
                        metadata.gid(),
                    ),
                );
            }
            if index == 0 {
                fs::hard_link(source.join("linked"), source.join("linked-alias")).unwrap();
                layer_expected.insert("linked-alias", layer_expected["linked"]);
            }
            let blob = directory.path().join(format!("layer-{index}"));
            let mut options = BuildImageOptions::new(
                source.to_path_buf(),
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                true,
            )
            .unwrap();
            if let Some(algorithm) = algorithm {
                options = options
                    .with_native(NativeLayout::Compressed(algorithm), 0)
                    .unwrap();
            }
            let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
            let standalone = directory.path().join(format!("standalone-{index}"));
            fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();
            verify(&blob, &layer_expected);
            verify(&standalone, &layer_expected);
            let source_blob = directory.path().join(hex::encode(image.full_blob_digest));
            fs::rename(blob, &source_blob).unwrap();
            sources.push(source_blob);
            expected.extend(layer_expected);
        }
        let merged = directory.path().join("merged");
        merge_image(
            &sources,
            WhiteoutSpec::Oci,
            &mut fs::File::create(&merged).unwrap(),
        )
        .unwrap();
        verify(&merged, &expected);
        let optimized = directory.path().join("optimized");
        fs::write(
            &optimized,
            rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
        )
        .unwrap();
        verify(&optimized, &expected);
    }
}

#[test]
fn merge_and_optimize_reselect_epoch_and_reencode_parent_inodes() {
    use nydus_core::build::bootstrap::BootstrapBuilder;
    use nydus_core::build::inode::{ChildRef, InodeInfo};
    use nydus_format::erofs::{
        EROFS_INODE_COMPACT_SIZE, EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN,
    };
    use nydus_test_utils::blob::FullBlob;

    for (uid, gid) in [(0, 0), (u16::MAX as u32 + 1, 0), (0, u16::MAX as u32 + 1)] {
        let directory = tempfile::tempdir().unwrap();
        let target = vec![b'a'; 4040];
        let mut inodes = vec![InodeInfo {
            mode: 0o040755,
            uid,
            gid,
            size: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 2,
            ino: 1,
            nid: 0,
            meta_offset: 0,
            is_extended: true,
            data: InodeData::Directory(Box::default()),
            xattrs: Vec::new(),
        }];
        let mut children = Vec::new();
        for (name, seconds) in [
            ("early", 100),
            ("file-a", 300),
            ("file-b", 300),
            ("link", 300),
        ] {
            let is_symlink = name == "link";
            let size = if is_symlink { target.len() as u64 } else { 0 };
            let index = inodes.len();
            children.push(ChildRef {
                name: name.as_bytes().to_vec(),
                file_type: if is_symlink {
                    EROFS_FT_SYMLINK
                } else {
                    EROFS_FT_REG_FILE
                },
                inode_index: index,
            });
            inodes.push(InodeInfo {
                mode: if is_symlink { 0o120777 } else { 0o100644 },
                uid,
                gid,
                size,
                mtime: seconds,
                mtime_nsec: 0,
                nlink: 1,
                ino: index as u32 + 1,
                nid: 0,
                meta_offset: 0,
                is_extended: ErofsInodeExtended::is_needed(size, uid, gid, 1),
                data: if is_symlink {
                    InodeData::Symlink {
                        target: target.clone(),
                        startblk: 0,
                    }
                } else {
                    InodeData::RegularFile {
                        chunk_index_entries: Vec::new(),
                        chunk_size_bits: 12,
                    }
                },
                xattrs: Vec::new(),
            });
        }
        if let InodeData::Directory(dir) = &mut inodes[0].data {
            dir.children = children;
        }
        let slots = [ErofsDeviceSlot::with_blob_id(0, &[0x11; 32]).unwrap()];
        let parent = directory.path().join("parent");
        let parent_bytes = BootstrapBuilder::new(&mut inodes)
            .epoch(100)
            .device_slots(&slots)
            .build()
            .unwrap();
        fs::write(&parent, &parent_bytes).unwrap();
        let blob_writer = crate::build::plain_blob_writer(Vec::new(), EROFS_BLOCK_SIZE);
        let full_blob_id = FullBlob::new(&[])
            .with_bootstrap(&parent_bytes)
            .with_blob_metadata(&blob_writer.blob_metadata().unwrap())
            .save_in(directory.path());
        let source = directory.path().join(hex::encode(full_blob_id));
        let merged = directory.path().join("merged");
        merge_image(
            &[source],
            WhiteoutSpec::Oci,
            &mut fs::File::create(&merged).unwrap(),
        )
        .unwrap();
        let optimized = directory.path().join("optimized");
        fs::write(
            &optimized,
            rewrite_bootstrap_with_ondemand_blob(&parent, &[0x55; 32], 1).unwrap(),
        )
        .unwrap();

        let eligible = !ErofsInodeExtended::is_needed(target.len() as u64, uid, gid, 1);
        let chosen_epoch = if eligible { 300 } else { 0 };
        for (path, epoch) in [
            (&parent, 100),
            (&merged, chosen_epoch),
            (&optimized, chosen_epoch),
        ] {
            let reader = ErofsReader::open_metadata_only(path).unwrap();
            assert_eq!(reader.superblock().epoch(), epoch);
            let root_nid = reader.superblock().root_nid();
            let root = reader.inode(root_nid).unwrap();
            assert_eq!(root.mtime(epoch), 0);
            let entries = reader.read_dir(root_nid, &root).unwrap();
            let entries: Vec<_> = entries
                .iter()
                .filter(|entry| entry.name != b"." && entry.name != b"..")
                .collect();
            assert_eq!(entries.len(), 4);
            for entry in entries {
                let inode = reader.inode(entry.nid).unwrap();
                let seconds = if entry.name == b"early" { 100 } else { 300 };
                let compact = eligible && seconds == epoch;
                assert_eq!(inode.header_size() == EROFS_INODE_COMPACT_SIZE, compact);
                assert_eq!(inode.mtime(epoch), seconds);
                assert_eq!(inode.mtime_nsec(reader.superblock().fixed_nsec()), 0);
                assert_eq!((inode.uid(), inode.gid(), inode.nlink()), (uid, gid, 1));
                if entry.name == b"link" {
                    assert_eq!(
                        inode.data_layout(),
                        if compact {
                            EROFS_INODE_FLAT_INLINE
                        } else {
                            EROFS_INODE_FLAT_PLAIN
                        }
                    );
                    assert_eq!(reader.read_symlink(entry.nid, &inode).unwrap(), target);
                }
            }
        }
    }
}

#[test]
fn merge_accepts_full_blob_when_file_size_matches_primary_image() {
    use crate::build::{build_image, BuildImageOptions};
    use crc32c::crc32c_append;
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("data"), vec![b'x'; 5000]).unwrap();

    let path = dir.path().join("blob");
    let image = build_image(
        &BuildImageOptions::new(
            source,
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            false,
        )
        .unwrap(),
        fs::File::create(&path).unwrap(),
    )
    .unwrap();

    let original_blob = fs::read(&path).unwrap();
    let data_size = usize::try_from(image.blob_footer.compressed_data_size()).unwrap();
    let bootstrap_offset = usize::try_from(image.blob_footer.bootstrap_offset()).unwrap();
    let compressed_bootstrap_size =
        usize::try_from(image.blob_footer.bootstrap_compressed_size().unwrap()).unwrap();
    let mut bootstrap = zstd::stream::decode_all(
        &original_blob[bootstrap_offset..bootstrap_offset + compressed_bootstrap_size],
    )
    .unwrap();
    let blocks_lo_offset =
        EROFS_SUPER_OFFSET as usize + std::mem::offset_of!(ErofsSuperblock, blocks_lo);
    let mut file_blocks = u32::try_from(original_blob.len() / EROFS_BLOCK_SIZE as usize).unwrap();
    let blob = loop {
        bootstrap[blocks_lo_offset..blocks_lo_offset + 4]
            .copy_from_slice(&file_blocks.to_le_bytes());
        let checksum_offset = EROFS_SUPER_OFFSET as usize + 4;
        bootstrap[checksum_offset..checksum_offset + 4].fill(0);
        let checksum = !crc32c_append(
            0u32,
            &bootstrap[EROFS_SUPER_OFFSET as usize..EROFS_BLOCK_SIZE as usize],
        );
        bootstrap[checksum_offset..checksum_offset + 4].copy_from_slice(&checksum.to_le_bytes());

        let mut rebuilt = original_blob[..data_size].to_vec();
        nydus_format::blob::finish_full_blob(
            &mut rebuilt,
            data_size as u64,
            Some(&zstd::encode_all(&bootstrap[..], zstd::DEFAULT_COMPRESSION_LEVEL).unwrap()),
            image.blob_metadata.as_ref(),
        )
        .unwrap();
        assert_eq!(rebuilt.len() % EROFS_BLOCK_SIZE as usize, 0);
        let rebuilt_blocks = u32::try_from(rebuilt.len() / EROFS_BLOCK_SIZE as usize).unwrap();
        if rebuilt_blocks == file_blocks {
            break rebuilt;
        }
        file_blocks = rebuilt_blocks;
    };
    fs::write(&path, blob).unwrap();

    let reader = ErofsReader::open_metadata_only(&path).unwrap();
    assert_eq!(reader.superblock().blocks(), u64::from(file_blocks));
    assert!(reader.blob_infos().unwrap()[0].blocks > 0);
    validate_single_layer_blob_source(&path, &reader).unwrap();
}

#[test]
fn no_xattr_marker_is_recomputed_after_merge_and_optimize() {
    use crate::build::{build_image, BuildImageOptions};
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;

    for (operation, source_has_xattrs, expected_no_xattr) in [
        ("keep", true, false),
        ("without-xattrs", false, true),
        ("whiteout", true, true),
        ("replace", true, true),
        ("opaque", true, true),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let lower = directory.path().join("lower");
        let upper = directory.path().join("upper");
        fs::create_dir_all(lower.join("nested")).unwrap();
        fs::create_dir_all(upper.join("nested")).unwrap();
        fs::write(lower.join("nested/entry"), vec![b'x'; 8193]).unwrap();
        if source_has_xattrs {
            xattr::set(lower.join("nested/entry"), "user.test", b"preserved value").unwrap();
            xattr::set(lower.join("nested/entry"), "user.empty", b"").unwrap();
        }
        let upper_entry = match operation {
            "whiteout" => "nested/.wh.entry",
            "replace" => "nested/entry",
            "opaque" => "nested/.wh..wh..opq",
            _ => "unrelated",
        };
        fs::write(upper.join(upper_entry), b"").unwrap();
        let mut sources = Vec::new();
        for (index, source) in [lower, upper].into_iter().enumerate() {
            let blob = directory.path().join(format!("layer-{index}"));
            let image = build_image(
                &BuildImageOptions::new(
                    source,
                    EROFS_BLOCK_SIZE,
                    BlobMetadataCompressor::None,
                    HashSet::new(),
                    true,
                )
                .unwrap(),
                fs::File::create(&blob).unwrap(),
            )
            .unwrap();
            let standalone = directory.path().join(format!("bootstrap-{index}"));
            fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();
            for path in [&blob, &standalone] {
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(
                    reader
                        .read_xattrs(root_nid, &root)
                        .unwrap()
                        .iter()
                        .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                    index == 1 || !source_has_xattrs
                );
            }
            let source = directory.path().join(hex::encode(image.full_blob_digest));
            fs::rename(blob, &source).unwrap();
            sources.push(source);
        }
        let merged = directory.path().join("merged");
        merge_image(
            &sources,
            WhiteoutSpec::Oci,
            &mut fs::File::create(&merged).unwrap(),
        )
        .unwrap();
        let optimized = directory.path().join("optimized");
        fs::write(
            &optimized,
            rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
        )
        .unwrap();
        for path in [&merged, &optimized] {
            let reader = ErofsReader::open_metadata_only(path).unwrap();
            let root_nid = reader.superblock().root_nid();
            let root = reader.inode(root_nid).unwrap();
            assert_eq!(
                reader
                    .read_xattrs(root_nid, &root)
                    .unwrap()
                    .iter()
                    .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                expected_no_xattr,
                "{operation}: {}",
                path.display()
            );

            let mut visible_xattrs = BTreeMap::new();
            let mut pending = vec![(Vec::new(), root_nid)];
            while let Some((relative_path, nid)) = pending.pop() {
                let inode = reader.inode(nid).unwrap();
                let mut xattrs: Vec<(Vec<u8>, Vec<u8>)> = reader
                    .read_xattrs(nid, &inode)
                    .unwrap()
                    .into_iter()
                    .filter(|entry| nid != root_nid || !entry.is_nydus())
                    .map(|entry| (entry.name(), entry.value))
                    .collect();
                if !xattrs.is_empty() {
                    xattrs.sort();
                    visible_xattrs.insert(relative_path.clone(), xattrs);
                }
                if inode.file_type() == EROFS_FT_DIR {
                    for entry in reader.read_dir(nid, &inode).unwrap() {
                        if entry.name == b"." || entry.name == b".." {
                            continue;
                        }
                        let mut child_path = relative_path.clone();
                        if !child_path.is_empty() {
                            child_path.push(b'/');
                        }
                        child_path.extend_from_slice(&entry.name);
                        pending.push((child_path, entry.nid));
                    }
                }
            }
            let expected_xattrs = if expected_no_xattr {
                BTreeMap::new()
            } else {
                BTreeMap::from([(
                    b"nested/entry".to_vec(),
                    vec![
                        (b"user.empty".to_vec(), Vec::new()),
                        (b"user.test".to_vec(), b"preserved value".to_vec()),
                    ],
                )])
            };
            assert_eq!(
                visible_xattrs,
                expected_xattrs,
                "{operation}: {}",
                path.display()
            );
        }
    }
}

#[test]
fn whiteout_semantics_follow_the_oci_rules() {
    type Layers = &'static [&'static [(&'static str, u8)]];
    let cases: [(&str, Layers, &[&str]); 4] = [
        (
            "opaque marker clears lower entries and is dropped",
            &[
                &[("old.txt", EROFS_FT_REG_FILE), ("subdir", EROFS_FT_DIR)],
                &[(OPAQUE, EROFS_FT_REG_FILE), ("new.txt", EROFS_FT_REG_FILE)],
            ],
            &["new.txt"],
        ),
        (
            "plain whiteout removes the lower entry and the marker",
            &[
                &[("kept", EROFS_FT_REG_FILE), ("removed", EROFS_FT_REG_FILE)],
                &[(".wh.removed", EROFS_FT_REG_FILE)],
            ],
            &["kept"],
        ),
        (
            "bottom layer whiteout markers are never emitted",
            &[&[
                (".wh.lower-only", EROFS_FT_REG_FILE),
                (OPAQUE, EROFS_FT_REG_FILE),
                ("fresh", EROFS_FT_REG_FILE),
            ]],
            &["fresh"],
        ),
        (
            "lower whiteout marker does not delete a later upper entry",
            &[
                &[(".wh.recreated", EROFS_FT_REG_FILE)],
                &[("recreated", EROFS_FT_REG_FILE)],
            ],
            &["recreated"],
        ),
    ];

    for (case, layers, expected) in cases {
        let mut dir = MergedDir::default();
        for (layer_index, layer) in layers.iter().enumerate() {
            dir.apply_raw(entries(layer), layer_index, WhiteoutSpec::Oci);
        }
        let merged = dir.into_entries();
        assert_eq!(merged_names(&merged), expected, "{case}");
    }
}

#[test]
fn upper_whiteout_does_not_delete_same_layer_dotfile() {
    let mut dir = MergedDir::default();
    dir.apply_raw(
        entries(&[(".dotfile", EROFS_FT_REG_FILE)]),
        0,
        WhiteoutSpec::Oci,
    );
    dir.apply_raw(
        entries(&[
            (".dotfile", EROFS_FT_REG_FILE),
            (".wh..dotfile", EROFS_FT_REG_FILE),
        ]),
        1,
        WhiteoutSpec::Oci,
    );
    let merged = dir.into_entries();
    assert_eq!(merged_names(&merged), vec![".dotfile"]);
    assert_eq!(
        merged[b".dotfile".as_slice()].entries,
        vec![LayerInode {
            layer_index: 1,
            nid: 1
        }]
    );
}

#[test]
fn directories_stack_variants_and_files_shadow() {
    let mut dir = MergedDir::default();
    dir.apply_raw(
        entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
        0,
        WhiteoutSpec::Oci,
    );
    dir.apply_raw(
        entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
        1,
        WhiteoutSpec::Oci,
    );
    let merged = dir.into_entries();
    let d = &merged[b"dir".as_slice()];
    assert!(d.is_dir);
    assert_eq!(
        d.entries,
        vec![
            LayerInode {
                layer_index: 0,
                nid: 1
            },
            LayerInode {
                layer_index: 1,
                nid: 1
            },
        ]
    );
    let file = &merged[b"file".as_slice()];
    assert_eq!(
        file.entries,
        vec![LayerInode {
            layer_index: 1,
            nid: 2
        }]
    );
}

#[test]
fn upper_file_replaces_lower_directory() {
    let mut dir = MergedDir::default();
    dir.apply_raw(entries(&[("path", EROFS_FT_DIR)]), 0, WhiteoutSpec::Oci);
    dir.apply_raw(
        entries(&[("path", EROFS_FT_REG_FILE)]),
        1,
        WhiteoutSpec::Oci,
    );
    let merged = dir.into_entries();
    let node = &merged[b"path".as_slice()];
    assert!(!node.is_dir);
    assert_eq!(
        node.entries,
        vec![LayerInode {
            layer_index: 1,
            nid: 1
        }]
    );
}

fn set_mtime(path: &Path, secs: i64, nanoseconds: i64) {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: nanoseconds,
        },
    ];
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(rc, 0, "utimensat failed for {}", path.display());
}

/// Guards against the build and merge flatteners drifting apart: building
/// a directory tree directly and merging a single layer built from that
/// same tree must emit identical inode sequences (the merged root's
/// prefetch xattr aside, which is stamped on after flattening).
#[test]
fn build_and_single_layer_merge_produce_identical_inodes() {
    use crate::build::{build_image, BuildImageOptions};
    use nydus_core::build::inode::build_tree;
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir_all(source.join("dir1").join("subdir")).unwrap();
    fs::write(source.join("dir1").join("file_a"), b"hardlinked contents").unwrap();
    fs::write(source.join("file_b"), vec![b'x'; 5000]).unwrap();
    fs::write(source.join("empty"), b"").unwrap();
    fs::hard_link(source.join("dir1").join("file_a"), source.join("link_a")).unwrap();
    std::os::unix::fs::symlink("file_b", source.join("sym")).unwrap();
    let fifo = std::ffi::CString::new(source.join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    // Hardlinks to non-regular files must also survive the merge round
    // trip as shared inodes (on Linux link(2) does not follow symlinks,
    // so `link_sym` shares the symlink's inode).
    fs::hard_link(source.join("fifo"), source.join("link_fifo")).unwrap();
    fs::hard_link(source.join("sym"), source.join("link_sym")).unwrap();
    // `link_a` shares its inode with `dir1/file_a`, so its mtime is set
    // through that path.
    for (i, rel) in [
        "dir1/subdir",
        "dir1/file_a",
        "dir1",
        "file_b",
        "empty",
        "sym",
        "fifo",
    ]
    .iter()
    .enumerate()
    {
        set_mtime(
            &source.join(rel),
            1_700_000_000 + i as i64,
            i as i64 * 123_456_789,
        );
    }

    // Path A: build the tree straight from the host directory.
    let excludes = HashSet::new();
    let scratch_blob = dir.path().join("scratch.blob");
    let mut blob_writer =
        crate::build::plain_blob_writer(fs::File::create(&scratch_blob).unwrap(), EROFS_BLOCK_SIZE);
    let mut built = build_tree(&source, &mut blob_writer, EROFS_BLOCK_SIZE, &excludes).unwrap();
    blob_writer.finish().unwrap();
    nydus_core::build::inode::resolve_chunk_addrs(&mut built, &blob_writer).unwrap();

    // Path B: build the same tree into a full blob, then load it back as
    // a single merge layer and flatten it.
    let blob_path = dir.path().join("layer.blob");
    let image = build_image(
        &BuildImageOptions::new(
            source.clone(),
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            excludes.clone(),
            false,
        )
        .unwrap()
        // The same pack geometry `plain_blob_writer` picks for path A.
        .with_chunk_group_min_size(EROFS_BLOCK_SIZE)
        .unwrap(),
        fs::File::create(&blob_path).unwrap(),
    )
    .unwrap();
    let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
    fs::rename(&blob_path, &merge_source).unwrap();

    let source_blob_id = parse_source_blob_id(&merge_source).unwrap();
    let mut device_slots = Vec::new();
    let mut blob_indexes = HashMap::new();
    let reader = ErofsReader::open_metadata_only(&merge_source).unwrap();
    validate_single_layer_blob_source(&merge_source, &reader).unwrap();
    let local_to_global = register_blobs(
        &reader,
        source_blob_id,
        &mut device_slots,
        &mut blob_indexes,
    )
    .unwrap();
    let layers = [MergeLayer::new(
        0,
        reader,
        local_to_global,
        HashMap::new(),
        None,
    )];
    let root = MergedNode::root_for_rewrite(&layers);
    let mut merged = flatten_tree(root, &mut ()).unwrap();

    // The layer bootstrap carries the prefetch xattr the build stamps on
    // its root after flattening; drop it so the roots compare equal.
    merged[0]
        .xattrs
        .retain(|entry| !entry.is_nydus_prefetch_blobs());

    assert_eq!(built.len(), merged.len(), "inode count differs");
    for (i, (a, b)) in built.iter().zip(merged.iter()).enumerate() {
        assert_eq!(a.mode, b.mode, "mode differs at inode {i}");
        assert_eq!(a.uid, b.uid, "uid differs at inode {i}");
        assert_eq!(a.gid, b.gid, "gid differs at inode {i}");
        assert_eq!(a.size, b.size, "size differs at inode {i}");
        assert_eq!(a.mtime, b.mtime, "mtime differs at inode {i}");
        assert_eq!(
            a.mtime_nsec, b.mtime_nsec,
            "mtime_nsec differs at inode {i}"
        );
        assert_eq!(a.nlink, b.nlink, "nlink differs at inode {i}");
        assert_eq!(a.ino, b.ino, "ino differs at inode {i}");
        assert_eq!(
            a.is_extended, b.is_extended,
            "is_extended differs at inode {i}"
        );
        assert_eq!(a.xattrs, b.xattrs, "xattrs differ at inode {i}");
        match (&a.data, &b.data) {
            (
                InodeData::RegularFile {
                    chunk_index_entries: chunks_a,
                    chunk_size_bits: bits_a,
                },
                InodeData::RegularFile {
                    chunk_index_entries: chunks_b,
                    chunk_size_bits: bits_b,
                },
            ) => {
                assert_eq!(bits_a, bits_b, "chunk_size_bits differ at inode {i}");
                assert_eq!(
                    chunks_a.len(),
                    chunks_b.len(),
                    "chunk count differs at inode {i}"
                );
                for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
                    assert_eq!(ca.blkaddr, cb.blkaddr, "chunk blkaddr differs at inode {i}");
                    assert_eq!(
                        ca.device_id, cb.device_id,
                        "chunk device differs at inode {i}"
                    );
                }
            }
            (InodeData::Directory(dir_a), InodeData::Directory(dir_b)) => {
                let children_a = &dir_a.children;
                let children_b = &dir_b.children;
                assert_eq!(
                    children_a.len(),
                    children_b.len(),
                    "child count differs at inode {i}"
                );
                for (ca, cb) in children_a.iter().zip(children_b.iter()) {
                    assert_eq!(ca.name, cb.name, "child name differs at inode {i}");
                    assert_eq!(
                        ca.file_type, cb.file_type,
                        "child type differs at inode {i}"
                    );
                    assert_eq!(
                        ca.inode_index, cb.inode_index,
                        "child index differs at inode {i}"
                    );
                }
            }
            (
                InodeData::Symlink {
                    target: target_a,
                    startblk: startblk_a,
                },
                InodeData::Symlink {
                    target: target_b,
                    startblk: startblk_b,
                },
            ) => {
                assert_eq!(target_a, target_b, "symlink target differs at inode {i}");
                assert_eq!(
                    startblk_a, startblk_b,
                    "symlink startblk differs at inode {i}"
                );
            }
            (InodeData::Device { rdev: rdev_a }, InodeData::Device { rdev: rdev_b }) => {
                assert_eq!(rdev_a, rdev_b, "rdev differs at inode {i}");
            }
            (InodeData::FifoOrSocket, InodeData::FifoOrSocket) => {}
            _ => panic!("inode {i} kind differs between build and merge"),
        }
    }

    // Pin the directory policy host-independently: nlink counts `.`, the
    // parent's entry, and one `..` per subdirectory, and the format
    // decision uses the computed values — whatever the host filesystem
    // reports for directories.
    let mut directories = 0;
    for (i, inode) in built.iter().enumerate() {
        if let InodeData::Directory(dir) = &inode.data {
            let children = &dir.children;
            directories += 1;
            let subdirs = children
                .iter()
                .filter(|child| child.file_type == EROFS_FT_DIR)
                .count() as u32;
            assert_eq!(
                inode.nlink,
                2 + subdirs,
                "directory nlink policy at inode {i}"
            );
            assert_eq!(
                inode.is_extended,
                ErofsInodeExtended::is_needed(0, inode.uid, inode.gid, inode.nlink as u64),
                "directory format policy at inode {i}"
            );
        }
    }
    assert_eq!(directories, 3);

    let merged_bytes = BootstrapBuilder::new(&mut merged)
        .device_slots(&device_slots)
        .flattened()
        .build()
        .unwrap();
    let merged_path = dir.path().join("merged.bootstrap");
    fs::write(&merged_path, merged_bytes).unwrap();
    let reader = ErofsReader::open_metadata_only(&merged_path).unwrap();
    for (expected, rendered) in built.iter().zip(&merged) {
        let inode = reader.inode(rendered.nid).unwrap();
        assert_eq!(inode.mtime(reader.superblock().epoch()), expected.mtime);
        assert_eq!(
            inode.mtime_nsec(reader.superblock().fixed_nsec()),
            expected.mtime_nsec
        );
    }
    let optimized_path = dir.path().join("optimized.bootstrap");
    fs::write(
        &optimized_path,
        rewrite_bootstrap_with_ondemand_blob(&merged_path, &[0xab; EROFS_BLOB_ID_SIZE], 1).unwrap(),
    )
    .unwrap();
    let optimized = ErofsReader::open_metadata_only(&optimized_path).unwrap();
    let optimized_layer = [MergeLayer::new(
        0,
        optimized,
        [(1, 1), (2, 2)].into_iter().collect(),
        HashMap::new(),
        None,
    )];
    let optimized_root = MergedNode::root(&optimized_layer, WhiteoutSpec::Oci);
    let optimized_inodes = flatten_tree(optimized_root, &mut ()).unwrap();
    assert_eq!(built.len(), optimized_inodes.len());
    for (expected, actual) in built.iter().zip(optimized_inodes) {
        assert_eq!(actual.mtime, expected.mtime);
        assert_eq!(actual.mtime_nsec, expected.mtime_nsec);
    }
}

/// Hardlink groups must survive a multi-layer merge: links within one
/// layer keep sharing a single merged inode (special files included),
/// and an upper layer shadowing one name splits only that name out of
/// its group.
#[test]
fn merge_preserves_hardlink_groups_across_layers() {
    use crate::build::{build_image, BuildImageOptions};
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let build_layer = |source: &Path, scratch: &str| -> PathBuf {
        let blob_path = dir.path().join(scratch);
        let image = build_image(
            &BuildImageOptions::new(
                source.to_path_buf(),
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
            .unwrap(),
            fs::File::create(&blob_path).unwrap(),
        )
        .unwrap();
        // Merge sources are named by their full blob digest.
        let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
        fs::rename(&blob_path, &merge_source).unwrap();
        merge_source
    };

    // Lower layer: a hardlinked fifo pair and a hardlinked regular pair.
    let lower = dir.path().join("lower");
    fs::create_dir_all(&lower).unwrap();
    let fifo = std::ffi::CString::new(lower.join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
    fs::hard_link(lower.join("fifo"), lower.join("fifo_link")).unwrap();
    fs::write(lower.join("shared_a"), b"lower contents").unwrap();
    fs::hard_link(lower.join("shared_a"), lower.join("shared_b")).unwrap();

    // Upper layer: shadows one name of the regular pair and carries its
    // own hardlinked symlink pair.
    let upper = dir.path().join("upper");
    fs::create_dir_all(&upper).unwrap();
    fs::write(upper.join("shared_b"), b"upper replacement").unwrap();
    std::os::unix::fs::symlink("shared_a", upper.join("sym")).unwrap();
    fs::hard_link(upper.join("sym"), upper.join("sym_link")).unwrap();

    let sources = [
        build_layer(&lower, "lower.blob"),
        build_layer(&upper, "upper.blob"),
    ];

    let mut device_slots = Vec::new();
    let mut blob_indexes = HashMap::new();
    let mut layers = Vec::new();
    for (layer_id, source) in sources.iter().enumerate() {
        let source_blob_id = parse_source_blob_id(source).unwrap();
        let reader = ErofsReader::open_metadata_only(source).unwrap();
        let local_to_global = register_blobs(
            &reader,
            source_blob_id,
            &mut device_slots,
            &mut blob_indexes,
        )
        .unwrap();
        layers.push(MergeLayer::new(
            layer_id as u32,
            reader,
            local_to_global,
            HashMap::new(),
            None,
        ));
    }
    let root = MergedNode::root_for_rewrite(&layers);
    let inodes = flatten_tree(root, &mut ()).unwrap();

    let InodeData::Directory(dir) = &inodes[0].data else {
        panic!("root should be a directory")
    };
    let children = &dir.children;
    let index_of = |name: &str| {
        children
            .iter()
            .find(|child| child.name == name.as_bytes())
            .unwrap_or_else(|| panic!("missing root entry {name}"))
            .inode_index
    };

    assert_eq!(
        index_of("fifo"),
        index_of("fifo_link"),
        "hardlinked fifo pair split by merge"
    );
    assert_eq!(
        index_of("sym"),
        index_of("sym_link"),
        "hardlinked symlink pair split by merge"
    );
    assert_ne!(
        index_of("shared_a"),
        index_of("shared_b"),
        "shadowed name must not share the lower group's inode"
    );
    assert_eq!(
        inodes[index_of("shared_b")].size,
        b"upper replacement".len() as u64,
        "shared_b must come from the upper layer"
    );
}

/// Writes an OCI layer tarball with the given regular files (`.wh.` names
/// are whiteouts) and returns its path.
fn write_tar_layer(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let path = dir.join(name);
    let mut builder = tar::Builder::new(fs::File::create(&path).unwrap());
    for (rel, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(1_700_000_000);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder.append_data(&mut header, rel, *data).unwrap();
    }
    builder.finish().unwrap();
    path
}

/// The block address of every lcluster index of a file of `size` bytes,
/// `None` for indexes that address no data (NONHEAD and EOF indexes).
fn lcluster_addrs(tail: &[u8], size: u64) -> Vec<Option<u32>> {
    tail[Z_EROFS_MAP_HEADER_SIZE + 8..]
        .chunks_exact(8)
        .enumerate()
        .map(|(i, index)| {
            let index = nydus_format::erofs::ZErofsLclusterIndex::from_bytes(index).unwrap();
            index.addresses_data(i, size).then_some(index.blkaddr())
        })
        .collect()
}

#[test]
fn z_layers_merge_into_one_device_table_with_relocated_addresses() {
    use crate::build::{build_image_from_tar_layer, BuildImageOptions, NativeLayout};
    use nydus_format::blob::BlobMetadataCompressor;
    use nydus_format::erofs::{ZErofsCompressor, EROFS_FT_REG_FILE, Z_EROFS_FRAGMENT_INODE_FLAG};
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    // Incompressible data so the big files keep one PLAIN/HEAD lcluster per
    // block and stay above the 64KiB fragment threshold.
    let noise: Vec<u8> = (0..200_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let lower = write_tar_layer(
        dir.path(),
        "lower.tar",
        &[
            ("big_lower", &noise[..100_000]),
            ("small_lower", b"lower small file"),
            ("gone", b"to be whited out"),
        ],
    );
    let upper = write_tar_layer(
        dir.path(),
        "upper.tar",
        &[
            ("big_upper", &noise[100_000..]),
            ("small_upper", b"upper small file, a bit longer"),
            ("empty_upper", b""),
            (".wh.gone", b""),
        ],
    );

    let options = BuildImageOptions::new(
        PathBuf::from("/unused"),
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap()
    .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
    .unwrap();

    // Merge sources are the full blobs named by their digest, like chunk
    // layers; the standalone bootstraps only serve the per-layer checks.
    let store = dir.path().join("store");
    fs::create_dir(&store).unwrap();
    let mut sources = Vec::new();
    let mut layer_packed_sizes = Vec::new();
    for (index, layer) in [lower, upper].iter().enumerate() {
        let tmp_path = dir.path().join(format!("blob{index}"));
        let layer =
            build_image_from_tar_layer(&options, layer, fs::File::create(&tmp_path).unwrap())
                .unwrap();
        let blob_path = store.join(hex::encode(layer.full_blob_digest));
        fs::rename(&tmp_path, &blob_path).unwrap();
        // A full blob: the layer data leads, a footer trails.
        let footer = nydus_format::blob::BlobFooter::from_blob_path(&blob_path).unwrap();
        assert_eq!(footer, layer.blob_footer);
        let bootstrap = layer.standalone_bootstrap.expect("requested");
        let meta_path = dir.path().join(format!("layer{index}.meta"));
        fs::write(&meta_path, &bootstrap).unwrap();

        let reader = ErofsReader::open_metadata_only(&meta_path).unwrap();
        let [info] = reader.blob_infos().unwrap() else {
            panic!("one device per layer");
        };
        assert_eq!(info.blob_id, layer.full_blob_digest);
        assert_eq!(
            info.blocks * EROFS_BLOCK_SIZE as u64,
            footer.compressed_data_size()
        );
        assert!(
            info.mapped_blkaddr * EROFS_BLOCK_SIZE as u64 >= bootstrap.len() as u64,
            "layer device must start past its bootstrap"
        );
        let packed_nid = reader.superblock().packed_nid().expect("fragments enabled");
        let packed = reader.inode(packed_nid).unwrap();
        assert_eq!(
            packed.size() % EROFS_BLOCK_SIZE as u64,
            0,
            "packed inode is block padded"
        );
        layer_packed_sizes.push(packed.size());
        sources.push(blob_path);
    }

    let mut merged = Vec::new();
    merge_image(&sources, WhiteoutSpec::Oci, &mut merged).unwrap();
    let merged_path = dir.path().join("merged.img");
    fs::write(&merged_path, &merged).unwrap();
    let reader = ErofsReader::open_metadata_only(&merged_path).unwrap();
    let infos = reader.blob_infos().unwrap();
    assert_eq!(infos.len(), 2);
    assert!(infos[0].mapped_blkaddr * EROFS_BLOCK_SIZE as u64 >= merged.len() as u64);
    assert_eq!(
        infos[1].mapped_blkaddr,
        (infos[0].mapped_blkaddr + infos[0].blocks)
            .next_multiple_of(FLATTENED_BLOB_ALIGNMENT / EROFS_BLOCK_SIZE as u64)
    );

    let root_nid = reader.superblock().root_nid();
    let root = reader.inode(root_nid).unwrap();
    let mut names: Vec<Vec<u8>> = reader
        .read_dir(root_nid, &root)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.name != b"." && entry.name != b"..")
        .map(|entry| entry.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            b"big_lower".to_vec(),
            b"big_upper".to_vec(),
            b"empty_upper".to_vec(),
            b"small_lower".to_vec(),
            b"small_upper".to_vec(),
        ],
        "whiteout applied, marker dropped"
    );

    let lookup = |name: &[u8]| {
        let nid = reader
            .lookup_dir_entry(root_nid, &root, name)
            .unwrap()
            .unwrap();
        let inode = reader.inode(nid).unwrap();
        assert_eq!(inode.file_type(), EROFS_FT_REG_FILE);
        assert_eq!(inode.data_layout(), EROFS_INODE_COMPRESSED_FULL);
        let tail = reader.read_z_inode_tail(nid, &inode).unwrap().to_vec();
        (inode.size(), tail)
    };
    // Big files: every lcluster address lies inside its layer's device.
    for (name, info) in [
        (&b"big_lower"[..], &infos[0]),
        (&b"big_upper"[..], &infos[1]),
    ] {
        let (size, tail) = lookup(name);
        assert_eq!(size, 100_000);
        let addrs = lcluster_addrs(&tail, size);
        assert_eq!(addrs.len(), 25);
        // An EOF index survives the merge with its block address 0.
        let last = &tail[tail.len() - 8..];
        if u16::from_le_bytes([last[2], last[3]]) != 0 {
            assert_eq!(addrs[24], None);
            assert_eq!(&last[4..8], &[0; 4]);
        }
        for addr in addrs.into_iter().flatten() {
            let addr = addr as u64;
            assert!(
                addr >= info.mapped_blkaddr && addr < info.mapped_blkaddr + info.blocks,
                "{} lcluster {addr} outside device [{}, {})",
                String::from_utf8_lossy(name),
                info.mapped_blkaddr,
                info.mapped_blkaddr + info.blocks
            );
        }
    }
    // Small files: fragments whose offsets are shifted by the packed
    // streams merged before their layer.
    let fragment_offset = |name: &[u8]| {
        let (_, tail) = lookup(name);
        assert_eq!(tail.len(), Z_EROFS_MAP_HEADER_SIZE);
        let head = u64::from_le_bytes(tail.try_into().unwrap());
        assert_ne!(head & Z_EROFS_FRAGMENT_INODE_FLAG, 0);
        head ^ Z_EROFS_FRAGMENT_INODE_FLAG
    };
    assert_eq!(fragment_offset(b"small_lower"), 0);
    assert_eq!(fragment_offset(b"small_upper"), layer_packed_sizes[0]);
    // Empty files are z inodes too, with no lclusters and no fragment.
    let (size, tail) = lookup(b"empty_upper");
    assert_eq!(size, 0);
    assert_eq!(tail.len(), Z_EROFS_MAP_HEADER_SIZE + 8);

    let packed_nid = reader.superblock().packed_nid().unwrap();
    let packed = reader.inode(packed_nid).unwrap();
    assert_eq!(packed.size(), layer_packed_sizes.iter().sum::<u64>());
    let packed_tail = reader.read_z_inode_tail(packed_nid, &packed).unwrap();
    let packed_addrs = lcluster_addrs(packed_tail, packed.size());
    assert_eq!(
        packed_addrs.len(),
        (packed.size() / EROFS_BLOCK_SIZE as u64) as usize
    );
    let head_addrs: Vec<u64> = packed_addrs.into_iter().flatten().map(u64::from).collect();
    assert!(head_addrs
        .iter()
        .any(|a| *a >= infos[0].mapped_blkaddr && *a < infos[0].mapped_blkaddr + infos[0].blocks));
    assert!(head_addrs
        .iter()
        .any(|a| *a >= infos[1].mapped_blkaddr && *a < infos[1].mapped_blkaddr + infos[1].blocks));
}

fn merge_native_tar_layers(dir: &Path, tar_layers: &[&Path]) -> ErofsReader {
    let options = BuildImageOptions::new(
        PathBuf::from("/unused"),
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap()
    .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
    .unwrap();

    let sources: Vec<PathBuf> = tar_layers
        .iter()
        .map(|tar_path| {
            let mut blob_bytes = Vec::new();
            let image =
                crate::build::build_image_from_tar_layer(&options, tar_path, &mut blob_bytes)
                    .unwrap();
            let path = dir.join(BlobId::from(image.full_blob_digest).to_string());
            fs::write(&path, &blob_bytes).unwrap();
            path
        })
        .collect();

    let boot_path = dir.join("merged.boot");
    merge_image(
        &sources,
        WhiteoutSpec::Oci,
        &mut fs::File::create(&boot_path).unwrap(),
    )
    .unwrap();

    ErofsReader::open_metadata_only(&boot_path).unwrap()
}

#[test]
fn merge_preserves_directory_named_wh_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let lower_tar = write_tar_layer(dir.path(), "lower.tar", &[("etc/passwd", b"inside")]);
    let upper_tar = write_tar_layer(dir.path(), "upper.tar", &[(".wh.etc/somefile", b"keep")]);

    let reader = merge_native_tar_layers(dir.path(), &[&lower_tar, &upper_tar]);
    let root_nid = reader.superblock().root_nid();
    let root = reader.inode(root_nid).unwrap();
    assert!(
        reader
            .lookup_dir_entry(root_nid, &root, b"etc")
            .unwrap()
            .is_some(),
        "directory named .wh.etc must not whiteout lower etc/"
    );

    let wh_dir_nid = reader
        .lookup_dir_entry(root_nid, &root, b".wh.etc")
        .unwrap()
        .expect(".wh.etc directory must survive merge");
    let wh_dir = reader.inode(wh_dir_nid).unwrap();
    assert_eq!(wh_dir.file_type(), EROFS_FT_DIR);
    assert!(reader
        .lookup_dir_entry(wh_dir_nid, &wh_dir, b"somefile")
        .unwrap()
        .is_some());
}

#[test]
fn merge_implicit_upper_parent_preserves_lower_dir_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let lower_tar = dir.path().join("lower.tar");
    {
        let file = fs::File::create(&lower_tar).unwrap();
        let mut builder = ::tar::Builder::new(file);

        let mut dir_header = ::tar::Header::new_gnu();
        dir_header.set_entry_type(::tar::EntryType::Directory);
        dir_header.set_mode(0o700);
        dir_header.set_uid(1000);
        dir_header.set_gid(1001);
        dir_header.set_size(0);
        dir_header.set_mtime(1_700_000_000);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, "d1/", std::io::empty())
            .unwrap();

        let mut file_header = ::tar::Header::new_gnu();
        file_header.set_entry_type(::tar::EntryType::Regular);
        file_header.set_mode(0o644);
        file_header.set_size(2);
        file_header.set_mtime(1_700_000_000);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, "d1/lower", &b"lo"[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let upper_tar = write_tar_layer(dir.path(), "upper.tar", &[("d1/upper", b"hi")]);

    let reader = merge_native_tar_layers(dir.path(), &[&lower_tar, &upper_tar]);
    let root_nid = reader.superblock().root_nid();
    let root = reader.inode(root_nid).unwrap();
    let d1_nid = reader
        .lookup_dir_entry(root_nid, &root, b"d1")
        .unwrap()
        .unwrap();
    let d1 = reader.inode(d1_nid).unwrap();

    assert_eq!(d1.mode() & 0o7777, 0o700);
    assert_eq!(d1.uid(), 1000);
    assert_eq!(d1.gid(), 1001);

    let xattrs = reader.read_xattrs(d1_nid, &d1).unwrap();
    assert!(!xattrs.iter().any(XattrEntry::is_nydus_merge_dir_implicit));
    assert!(reader
        .lookup_dir_entry(d1_nid, &d1, b"lower")
        .unwrap()
        .is_some());
    assert!(reader
        .lookup_dir_entry(d1_nid, &d1, b"upper")
        .unwrap()
        .is_some());
}

#[test]
fn deduplicate_points_repeated_large_chunks_at_the_lowest_layer() {
    use nydus_format::blob::{
        BlobMetadataChunkGroup, BlobMetadataChunkLength, BlobMetadataCompressor,
        BlobMetadataDigester,
    };

    let a = vec![1u8; EROFS_BLOCK_SIZE as usize];
    let b = vec![2u8; EROFS_BLOCK_SIZE as usize];
    let ab = [&a[..], &b[..]].concat();
    let small = [3u8; 100];
    let block = u64::from(EROFS_BLOCK_SIZE);
    let test_cases = vec![
        (
            vec![vec![vec![&a[..]]], vec![vec![&a[..]]], vec![vec![&a[..]]]],
            vec![
                HashMap::new(),
                HashMap::from([(
                    0,
                    ErofsChunkAddr {
                        blkaddr: 0,
                        device_id: 1,
                    },
                )]),
                HashMap::from([(
                    0,
                    ErofsChunkAddr {
                        blkaddr: 0,
                        device_id: 1,
                    },
                )]),
            ],
            ChunkDedupStats {
                chunk_count: 2,
                uncompressed_size: 2 * block,
            },
        ),
        (
            vec![vec![vec![&b[..]], vec![&a[..]]], vec![vec![&a[..]]]],
            vec![
                HashMap::new(),
                HashMap::from([(
                    0,
                    ErofsChunkAddr {
                        blkaddr: 1,
                        device_id: 1,
                    },
                )]),
            ],
            ChunkDedupStats {
                chunk_count: 1,
                uncompressed_size: block,
            },
        ),
        (
            vec![vec![vec![&a[..]], vec![&a[..]]], vec![vec![&a[..]]]],
            vec![
                HashMap::new(),
                HashMap::from([(
                    0,
                    ErofsChunkAddr {
                        blkaddr: 0,
                        device_id: 1,
                    },
                )]),
            ],
            ChunkDedupStats {
                chunk_count: 1,
                uncompressed_size: block,
            },
        ),
        (
            vec![vec![vec![&small[..]]], vec![vec![&small[..]]]],
            vec![HashMap::new(), HashMap::new()],
            ChunkDedupStats::default(),
        ),
        (
            vec![
                vec![vec![&a[..], &b[..]]],
                vec![vec![&ab[..]]],
                vec![vec![&ab[..]]],
            ],
            vec![
                HashMap::new(),
                HashMap::new(),
                HashMap::from([(
                    0,
                    ErofsChunkAddr {
                        blkaddr: 0,
                        device_id: 2,
                    },
                )]),
            ],
            ChunkDedupStats {
                chunk_count: 1,
                uncompressed_size: 2 * block,
            },
        ),
    ];

    for (layers, expected_deduplicated_chunks, expected_stats) in test_cases {
        let mut deduplicator = ChunkDeduplicator::default();
        let mut deduplicated_chunks = Vec::new();

        for (index, groups) in layers.iter().enumerate() {
            let mut chunk_groups = Vec::new();
            let mut chunk_lengths = Vec::new();
            let mut chunk_group_digests = Vec::new();
            let (mut compressed_offset, mut logical_block_offset, mut first_chunk_index) =
                (0, 0, 0);

            for chunks in groups {
                let payload = chunks.concat();
                chunk_groups.push(BlobMetadataChunkGroup::new(
                    compressed_offset,
                    logical_block_offset,
                    first_chunk_index,
                    payload.len() as u32,
                    crc32c::crc32c(&payload),
                ));
                chunk_lengths.extend(
                    chunks
                        .iter()
                        .map(|chunk| BlobMetadataChunkLength::new(chunk.len() as u32)),
                );
                chunk_group_digests.push(BlobMetadataChunkGroupDigest::from_chunks(
                    chunks.iter().copied(),
                ));
                compressed_offset += payload.len() as u64;
                logical_block_offset += chunks
                    .iter()
                    .map(|chunk| (chunk.len() as u32).div_ceil(EROFS_BLOCK_SIZE))
                    .sum::<u32>();
                first_chunk_index += chunks.len() as u32;
            }

            chunk_groups.push(BlobMetadataChunkGroup::new(
                compressed_offset,
                logical_block_offset,
                first_chunk_index,
                0,
                0,
            ));

            let metadata = BlobMetadata::new(
                2,
                1,
                BlobMetadataCompressor::None,
                Some(BlobMetadataDigester::Blake3),
                chunk_groups,
                chunk_lengths,
                chunk_group_digests,
                Vec::new(),
            )
            .unwrap();

            deduplicated_chunks.push(deduplicator.deduplicate(&metadata, index as u16 + 1));
        }

        assert_eq!(deduplicated_chunks, expected_deduplicated_chunks);
        assert_eq!(deduplicator.stats, expected_stats);
    }
}

#[test]
fn merge_image_deduplicates_chunks_across_layers() {
    use crate::build::{build_image, BuildImageOptions, NativeLayout};
    use nydus_backend::Local;
    use nydus_format::blob::{BlobMetadataCompressor, BlobMetadataDigester};
    use std::collections::HashSet;
    use std::sync::Arc;

    let data = (0..(2 << 20) + 12345u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect::<Vec<_>>();
    let test_cases = vec![
        (
            2,
            BlobMetadataCompressor::None,
            Some(BlobMetadataDigester::Blake3),
            None,
            ChunkDedupStats {
                chunk_count: 1,
                uncompressed_size: 2 << 20,
            },
        ),
        (
            3,
            BlobMetadataCompressor::None,
            Some(BlobMetadataDigester::Blake3),
            None,
            ChunkDedupStats {
                chunk_count: 2,
                uncompressed_size: 4 << 20,
            },
        ),
        (
            2,
            BlobMetadataCompressor::Zstd,
            Some(BlobMetadataDigester::Blake3),
            None,
            ChunkDedupStats {
                chunk_count: 1,
                uncompressed_size: 2 << 20,
            },
        ),
        (
            2,
            BlobMetadataCompressor::None,
            None,
            None,
            ChunkDedupStats::default(),
        ),
        (
            2,
            BlobMetadataCompressor::None,
            Some(BlobMetadataDigester::Blake3),
            Some(NativeLayout::Plain),
            ChunkDedupStats::default(),
        ),
    ];

    for (layer_count, compressor, digester, native, expected_stats) in test_cases {
        let directory = tempfile::tempdir().unwrap();
        let mut sources = Vec::new();

        for layer in 0..layer_count {
            let source = directory.path().join(format!("source-{layer}"));
            fs::create_dir(&source).unwrap();
            fs::write(source.join(format!("layer-{layer}")), &data).unwrap();

            let mut options =
                BuildImageOptions::new(source, 2 << 20, compressor, HashSet::new(), true)
                    .unwrap()
                    .with_digester(digester);
            if let Some(native) = native {
                options = options.with_native(native, 0).unwrap();
            }

            let blob = directory.path().join("blob");
            let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
            let path = directory.path().join(hex::encode(image.full_blob_digest));
            fs::rename(blob, &path).unwrap();
            sources.push(path);
        }

        let bootstrap = directory.path().join("bootstrap");
        let stats = merge_image(
            &sources,
            WhiteoutSpec::Oci,
            &mut fs::File::create(&bootstrap).unwrap(),
        )
        .unwrap();
        assert_eq!(stats, expected_stats);

        let reader = ErofsReader::open_bootstrap(
            &bootstrap,
            Arc::new(Local::new(
                directory.path().to_path_buf(),
                Arc::new(nydus_core::Metrics::new()),
            )),
            Some(&directory.path().join("cache")),
            None,
            nydus_core::CacheOptions::default(),
        )
        .unwrap();

        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let entries = (0..layer_count)
            .map(|layer| {
                let nid = reader
                    .lookup_dir_entry(root_nid, &root, format!("layer-{layer}").as_bytes())
                    .unwrap()
                    .unwrap();
                let inode = reader.inode(nid).unwrap();

                let mut contents = Vec::new();
                reader
                    .write_file_data_to(nid, &inode, 0, data.len() as u32, &mut contents)
                    .unwrap();
                assert_eq!(contents, data);

                reader.read_chunk_index_entries(nid, &inode).unwrap()
            })
            .collect::<Vec<_>>();

        for upper in &entries[1..] {
            assert_eq!(upper[0] == entries[0][0], expected_stats.chunk_count > 0);
            assert_ne!(upper[1], entries[0][1]);
        }
    }
}

fn append_tar_dir(builder: &mut ::tar::Builder<fs::File>, path: &str, mode: u32) {
    let mut hdr = ::tar::Header::new_gnu();
    hdr.set_entry_type(::tar::EntryType::Directory);
    hdr.set_mode(mode);
    hdr.set_size(0);
    hdr.set_mtime(1_700_000_000);
    hdr.set_cksum();
    builder
        .append_data(&mut hdr, path, std::io::empty())
        .unwrap();
}

fn append_tar_file(builder: &mut ::tar::Builder<fs::File>, path: &str, data: &[u8]) {
    let mut hdr = ::tar::Header::new_gnu();
    hdr.set_entry_type(::tar::EntryType::Regular);
    hdr.set_mode(0o644);
    hdr.set_size(data.len() as u64);
    hdr.set_mtime(1_700_000_000);
    hdr.set_cksum();
    builder.append_data(&mut hdr, path, data).unwrap();
}

fn lookup_path(reader: &ErofsReader, components: &[&[u8]]) -> Option<u64> {
    let mut nid = reader.superblock().root_nid();
    for comp in components {
        let inode = reader.inode(nid).unwrap();
        nid = reader.lookup_dir_entry(nid, &inode, comp).unwrap()?;
    }
    Some(nid)
}

fn chunk_test_data(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(31).wrapping_add(seed) & 0xff) as u8)
        .collect()
}

fn merge_to_bootstrap_bytes(sources: &[PathBuf], whiteout_spec: WhiteoutSpec) -> Result<Vec<u8>> {
    let mut bootstrap = Vec::new();
    merge_image(sources, whiteout_spec, &mut bootstrap)?;
    Ok(bootstrap)
}

fn open_merged(blob_dir: &Path, bootstrap: &Path, cache_name: &str) -> ErofsReader {
    ErofsReader::open_bootstrap(
        bootstrap,
        Arc::new(Local::new(
            blob_dir.to_path_buf(),
            Arc::new(nydus_core::Metrics::new()),
        )),
        Some(&blob_dir.join(cache_name)),
        None,
        nydus_core::CacheOptions::default(),
    )
    .unwrap()
}

fn merged_file(reader: &ErofsReader, name: &[u8]) -> (u64, Vec<u8>) {
    let nid = lookup_path(reader, &[name]).unwrap();
    let inode = reader.inode(nid).unwrap();
    let mut got = Vec::new();
    reader
        .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut got)
        .unwrap();
    (nid, got)
}

#[test]
fn merge_z_erofs_skips_empty_layers_and_deduplicates_identical_blobs() {
    use nydus_format::erofs::ZErofsCompressor;

    let dir = tempfile::tempdir().unwrap();
    let layer1 = build_merge_layer(
        dir.path(),
        "layer1",
        Some(ZErofsCompressor::Lz4),
        &[("frag1", &vec![b'a'; 6000]), ("big1", &vec![b'b'; 70_000])],
    );
    let empty1 = build_merge_layer(dir.path(), "empty1", Some(ZErofsCompressor::Lz4), &[]);
    let empty2 = build_merge_layer(dir.path(), "empty2", Some(ZErofsCompressor::Lz4), &[]);
    let layer2 = build_merge_layer(
        dir.path(),
        "layer2",
        Some(ZErofsCompressor::Lz4),
        &[("frag2", &vec![b'c'; 5000])],
    );

    // Merge with two empty layers and one duplicate blob: only 2 device slots should remain.
    let merged = merge_to_bootstrap_bytes(
        &[
            layer1.clone(),
            empty1.clone(),
            empty2.clone(),
            layer1.clone(),
            layer2.clone(),
        ],
        WhiteoutSpec::Oci,
    )
    .unwrap();
    let merged_path = dir.path().join("merged.bootstrap");
    fs::write(&merged_path, &merged).unwrap();
    let reader = open_merged(dir.path(), &merged_path, "z-dedup-cache");
    assert_eq!(
        reader.blob_infos().unwrap().len(),
        2,
        "empty layers must be skipped and duplicate z_erofs blobs deduplicated"
    );
    for (name, expected) in [
        (&b"frag1"[..], vec![b'a'; 6000]),
        (&b"big1"[..], vec![b'b'; 70_000]),
        (&b"frag2"[..], vec![b'c'; 5000]),
    ] {
        let nid = lookup_path(&reader, &[name]).unwrap();
        let inode = reader.inode(nid).unwrap();
        let mut got = Vec::new();
        reader
            .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut got)
            .unwrap();
        assert_eq!(got, expected);
    }

    // Merging ONLY empty z_erofs layers produces a valid zero-device bootstrap.
    let all_empty = merge_to_bootstrap_bytes(&[empty1, empty2], WhiteoutSpec::Oci).unwrap();
    let all_empty_path = dir.path().join("empty.bootstrap");
    fs::write(&all_empty_path, &all_empty).unwrap();
    let empty_reader = ErofsReader::open_metadata_only(&all_empty_path).unwrap();
    assert!(empty_reader.blob_infos().unwrap().is_empty());
}

#[test]
fn merge_packed_inode_multi_block_and_extended_size_boundary() {
    use nydus_format::erofs::ZErofsCompressor;

    let dir = tempfile::tempdir().unwrap();
    let mut sources = Vec::new();
    let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
    for layer_idx in 0..4usize {
        let mut files = Vec::new();
        for file_idx in 0..8usize {
            let name = format!("l{layer_idx}_f{file_idx}");
            let payload =
                chunk_test_data(3000 + file_idx * 313, (layer_idx * 100 + file_idx) as u32);
            files.push((name.clone(), payload.clone()));
            expected.push((name, payload));
        }
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        sources.push(build_merge_layer(
            dir.path(),
            &format!("packed_l{layer_idx}"),
            Some(ZErofsCompressor::Lz4),
            &refs,
        ));
    }

    let merged = merge_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap();
    let merged_path = dir.path().join("packed_merged.bootstrap");
    fs::write(&merged_path, &merged).unwrap();
    let reader = open_merged(dir.path(), &merged_path, "packed-cache");
    let packed_nid = reader
        .superblock()
        .packed_nid()
        .expect("merged bootstrap must carry packed inode");
    let packed = reader.inode(packed_nid).unwrap();
    assert!(
        packed.size() > 16 * EROFS_BLOCK_SIZE as u64,
        "merged packed inode must span multiple blocks (got {})",
        packed.size()
    );
    for (name, data) in &expected {
        let nid = lookup_path(&reader, &[name.as_bytes()]).unwrap();
        let inode = reader.inode(nid).unwrap();
        let mut got = Vec::new();
        reader
            .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut got)
            .unwrap();
        assert_eq!(&got, data, "fragment mismatch for {name}");
    }

    // Verify packed_inode promotes to extended inode format above 4 GiB.
    let huge_size = u32::MAX as u64 + EROFS_BLOCK_SIZE as u64;
    let extended = packed_inode(&[], vec![0u8; 16], 1, huge_size, 0);
    assert!(extended.is_extended);
    assert_eq!(extended.size, huge_size);
}

#[test]
fn merge_permissive_same_layer_whiteout_handling() {
    let dir = tempfile::tempdir().unwrap();
    let lower_tar = dir.path().join("lower.tar");
    {
        let mut b = ::tar::Builder::new(fs::File::create(&lower_tar).unwrap());
        append_tar_dir(&mut b, "b/", 0o755);
        append_tar_dir(&mut b, "b/x/", 0o755);
        append_tar_file(&mut b, "b/keep", b"gone");
        b.finish().unwrap();
    }
    let late_wh_tar = dir.path().join("late_wh.tar");
    {
        let mut b = ::tar::Builder::new(fs::File::create(&late_wh_tar).unwrap());
        // `b/.wh.x` creates implicit `b/` before `.wh.b`.
        // Permitting this cleanly removes same-layer `b/` and hides lower `b/`.
        append_tar_file(&mut b, "b/.wh.x", b"");
        append_tar_file(&mut b, ".wh.b", b"");
        b.finish().unwrap();
    }
    let wh_before_implicit_tar = dir.path().join("wh_before_implicit.tar");
    {
        let mut b = ::tar::Builder::new(fs::File::create(&wh_before_implicit_tar).unwrap());
        // `.wh.b` before `b/new` without an explicit `b/` header:
        // wipes lower `b/` and keeps upper `b/new` without blocking builds.
        append_tar_file(&mut b, ".wh.b", b"");
        append_tar_file(&mut b, "b/new", b"ok");
        b.finish().unwrap();
    }

    // Layer 0 accepts both sequences.
    let r0 = merge_native_tar_layers(dir.path(), &[&late_wh_tar]);
    assert!(lookup_path(&r0, &[b"b"]).is_none());
    let r0_imp = merge_native_tar_layers(dir.path(), &[&wh_before_implicit_tar]);
    assert!(lookup_path(&r0_imp, &[b"b", b"new"]).is_some());

    // Layer > 0 also succeeds permissively and produces a clean merged view.
    let r_late = merge_native_tar_layers(dir.path(), &[&lower_tar, &late_wh_tar]);
    assert!(lookup_path(&r_late, &[b"b"]).is_none());

    let r_imp = merge_native_tar_layers(dir.path(), &[&lower_tar, &wh_before_implicit_tar]);
    assert!(lookup_path(&r_imp, &[b"b", b"keep"]).is_none());
    assert!(lookup_path(&r_imp, &[b"b", b"new"]).is_some());

    let r_repeat = merge_native_tar_layers(dir.path(), &[&late_wh_tar, &lower_tar, &late_wh_tar]);
    assert!(lookup_path(&r_repeat, &[b"b"]).is_none());
}

#[test]
fn merge_z_erofs_sandwich_duplicate_layers_with_whiteout_and_hardlinks() {
    use crate::build::{BuildImageOptions, NativeLayout};
    use nydus_format::blob::BlobMetadataCompressor;
    use nydus_format::erofs::ZErofsCompressor;
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let frag_payload = chunk_test_data(5000, 7);
    let big_payload = chunk_test_data(80_000, 9);
    let layer_a_tar = dir.path().join("a.tar");
    {
        let mut b = ::tar::Builder::new(fs::File::create(&layer_a_tar).unwrap());
        append_tar_file(&mut b, "frag", &frag_payload);
        let mut link_hdr = ::tar::Header::new_gnu();
        link_hdr.set_entry_type(::tar::EntryType::Link);
        link_hdr.set_mode(0o644);
        link_hdr.set_size(0);
        link_hdr.set_mtime(1_700_000_000);
        b.append_link(&mut link_hdr, "frag_link", "frag").unwrap();
        append_tar_file(&mut b, "big", &big_payload);
        b.finish().unwrap();
    }
    let wh_tar = dir.path().join("wh.tar");
    {
        let mut b = ::tar::Builder::new(fs::File::create(&wh_tar).unwrap());
        append_tar_file(&mut b, ".wh.frag", b"");
        append_tar_file(&mut b, ".wh.big", b"");
        b.finish().unwrap();
    }

    let options = BuildImageOptions::new(
        dir.path().to_path_buf(),
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap()
    .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
    .unwrap();

    let build_tar = |tar_path: &Path| -> PathBuf {
        let mut blob_bytes = Vec::new();
        let image =
            crate::build::build_image_from_tar_layer(&options, tar_path, &mut blob_bytes).unwrap();
        let path = dir.path().join(hex::encode(image.full_blob_digest));
        fs::write(&path, &blob_bytes).unwrap();
        path
    };

    let blob_a = build_tar(&layer_a_tar);
    let blob_wh = build_tar(&wh_tar);
    // Sandwich: [A, wh, A] — whiteout layer is empty-data (skipped), duplicate A shares 1 slot.
    let merged =
        merge_to_bootstrap_bytes(&[blob_a.clone(), blob_wh, blob_a], WhiteoutSpec::Oci).unwrap();
    let boot_path = dir.path().join("sandwich.boot");
    fs::write(&boot_path, &merged).unwrap();
    let reader = open_merged(dir.path(), &boot_path, "sandwich-cache");
    assert_eq!(reader.blob_infos().unwrap().len(), 1);

    let frag_nid = lookup_path(&reader, &[b"frag"]).unwrap();
    let frag_link_nid = lookup_path(&reader, &[b"frag_link"]).unwrap();
    assert_eq!(
        frag_nid, frag_link_nid,
        "reintroduced hardlinks must share one nid"
    );
    let frag_inode = reader.inode(frag_nid).unwrap();
    assert_eq!(frag_inode.nlink(), 2);
    let mut got_frag = Vec::new();
    reader
        .write_file_data_to(
            frag_nid,
            &frag_inode,
            0,
            frag_inode.size() as u32,
            &mut got_frag,
        )
        .unwrap();
    assert_eq!(got_frag, frag_payload);

    let big_nid = lookup_path(&reader, &[b"big"]).unwrap();
    let big_inode = reader.inode(big_nid).unwrap();
    let mut got_big = Vec::new();
    reader
        .write_file_data_to(
            big_nid,
            &big_inode,
            0,
            big_inode.size() as u32,
            &mut got_big,
        )
        .unwrap();
    assert_eq!(got_big, big_payload);
}

#[test]
fn merge_erofs_none_skips_empty_layers() {
    use crate::build::{build_image, BuildImageOptions, NativeLayout};
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let data = chunk_test_data(9000, 51);
    let data_layer = build_dir_layer(
        dir.path(),
        "src-data",
        Some(NativeLayout::Plain),
        &[("file", &data)],
    );

    let empty_src = dir.path().join("empty_raw");
    fs::create_dir(&empty_src).unwrap();
    fs::create_dir(empty_src.join("emptydir")).unwrap();
    let opts = BuildImageOptions::new(
        empty_src,
        EROFS_BLOCK_SIZE,
        BlobMetadataCompressor::None,
        HashSet::new(),
        true,
    )
    .unwrap()
    .with_native(NativeLayout::Plain, 0)
    .unwrap();
    let empty_blob = dir.path().join("empty_raw.blob");
    let image = build_image(&opts, fs::File::create(&empty_blob).unwrap()).unwrap();
    let empty_layer = dir.path().join(hex::encode(image.full_blob_digest));
    fs::rename(empty_blob, &empty_layer).unwrap();

    let bootstrap = dir.path().join("raw-with-empty.bootstrap");
    merge_image(
        &[data_layer, empty_layer],
        WhiteoutSpec::Oci,
        &mut fs::File::create(&bootstrap).unwrap(),
    )
    .unwrap();
    let reader = open_merged(dir.path(), &bootstrap, "cache-raw-empty");
    assert_eq!(
        reader.blob_infos().unwrap().len(),
        1,
        "empty erofs-none layer must not allocate a device slot"
    );
    let (_, got) = merged_file(&reader, b"file");
    assert_eq!(got, data);
    assert!(lookup_path(&reader, &[b"emptydir"]).is_some());
}

#[test]
fn rewrite_bootstrap_preserves_acl_cleared_subdir() {
    use nydus_core::build::inode::{build_tree, resolve_chunk_addrs};
    use nydus_format::erofs::{
        EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    };
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(src.join("p/sub")).unwrap();
    fs::write(src.join("p/sub/f"), b"hello").unwrap();

    let mut writer = crate::build::plain_blob_writer(
        fs::File::create(dir.path().join("data.blob")).unwrap(),
        EROFS_BLOCK_SIZE,
    );
    let mut inodes = build_tree(&src, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
    writer.finish().unwrap();
    resolve_chunk_addrs(&mut inodes, &writer).unwrap();

    // Attach a default ACL to `p/` while leaving `p/sub/` with no ACLs
    // (matching an already-merged bootstrap where `p/sub/` pre-dated `p/`'s
    // default ACL or explicitly cleared it).
    let mut def_acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, 7, 1000),
        (0x04, 5, u32::MAX),
        (0x10, 7, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        def_acl.extend_from_slice(&tag.to_le_bytes());
        def_acl.extend_from_slice(&perm.to_le_bytes());
        def_acl.extend_from_slice(&id.to_le_bytes());
    }
    let p_idx = match &inodes[0].data {
        InodeData::Directory(dir) => {
            dir.children
                .iter()
                .find(|c| c.name == b"p")
                .unwrap()
                .inode_index
        }
        _ => panic!("root must be a directory"),
    };
    inodes[p_idx].xattrs.push(XattrEntry {
        name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
        suffix: Vec::new(),
        value: def_acl.clone(),
    });

    let boot_path = dir.path().join("parent.boot");
    let slot = ErofsDeviceSlot::with_blob_id(1, &[0x11; 32]).unwrap();
    let boot_bytes = BootstrapBuilder::new(&mut inodes)
        .device_slots(&[slot])
        .build()
        .unwrap();
    fs::write(&boot_path, &boot_bytes).unwrap();

    let rewritten = rewrite_bootstrap_with_ondemand_blob(&boot_path, &[0x22; 32], 1).unwrap();
    let rewritten_path = dir.path().join("rewritten.boot");
    fs::write(&rewritten_path, &rewritten).unwrap();
    let reader = ErofsReader::open_metadata_only(&rewritten_path).unwrap();

    let p_nid = lookup_path(&reader, &[b"p"]).unwrap();
    let p_xattrs = reader
        .read_xattrs(p_nid, &reader.inode(p_nid).unwrap())
        .unwrap();
    assert!(p_xattrs
        .iter()
        .any(|e| e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT && e.value == def_acl));

    let sub_nid = lookup_path(&reader, &[b"p", b"sub"]).unwrap();
    let sub_xattrs = reader
        .read_xattrs(sub_nid, &reader.inode(sub_nid).unwrap())
        .unwrap();
    assert!(
        sub_xattrs.iter().all(|e| {
            e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                && e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
        }),
        "rewriting an already-merged bootstrap must not inject parent default ACLs onto child dirs"
    );
}

#[test]
fn merge_handles_nonempty_whiteout_dirs_and_ignores_root_opaque() {
    use crate::build::{build_image_from_tar_layer, BuildImageOptions};
    use nydus_format::blob::BlobMetadataCompressor;
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let build_tar_layer = |name: &str, entries: &[(&str, tar::EntryType, u32, &[u8])]| {
        let mut tb = tar::Builder::new(Vec::new());
        for &(path, kind, mode, body) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(kind);
            hdr.set_path(path).unwrap();
            hdr.set_mode(mode);
            hdr.set_size(body.len() as u64);
            hdr.set_mtime(1_700_000_000);
            hdr.set_cksum();
            tb.append(&hdr, body).unwrap();
        }
        let tar_path = dir.path().join(format!("{name}.tar"));
        fs::write(&tar_path, tb.into_inner().unwrap()).unwrap();
        let blob_path = dir.path().join(format!("{name}.blob"));
        let opts = BuildImageOptions::new(
            tar_path.clone(),
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            false,
        )
        .unwrap();
        let image =
            build_image_from_tar_layer(&opts, &tar_path, fs::File::create(&blob_path).unwrap())
                .unwrap();
        let final_path = dir.path().join(hex::encode(image.full_blob_digest));
        fs::rename(&blob_path, &final_path).unwrap();
        final_path
    };

    let l0 = build_tar_layer(
        "l0",
        &[
            ("foo", tar::EntryType::Regular, 0o644, b"old-foo"),
            ("keep", tar::EntryType::Regular, 0o644, b"keep-me"),
            ("d/", tar::EntryType::Directory, 0o755, b""),
            ("d/a", tar::EntryType::Regular, 0o644, b"old-a"),
        ],
    );
    let l1 = build_tar_layer(
        "l1",
        &[
            (".wh..wh..opq", tar::EntryType::Regular, 0o644, b""),
            (".wh.foo/", tar::EntryType::Directory, 0o700, b""),
            (".wh.foo/x", tar::EntryType::Regular, 0o644, b"x"),
            ("d/.wh..wh..opq/", tar::EntryType::Directory, 0o700, b""),
            ("d/.wh..wh..opq/y", tar::EntryType::Regular, 0o644, b"y"),
            ("d/b", tar::EntryType::Regular, 0o644, b"new-b"),
        ],
    );

    let bootstrap = dir.path().join("whdir.bootstrap");
    merge_image(
        &[l0, l1],
        WhiteoutSpec::Oci,
        &mut fs::File::create(&bootstrap).unwrap(),
    )
    .unwrap();
    let reader = open_merged(dir.path(), &bootstrap, "cache-whdir");

    assert!(lookup_path(&reader, &[b"foo"]).is_none());
    assert!(lookup_path(&reader, &[b"d", b"a"]).is_none());
    assert!(lookup_path(&reader, &[b".wh..wh..opq"]).is_none());
    assert!(lookup_path(&reader, &[b"keep"]).is_some());
    assert!(lookup_path(&reader, &[b"d", b"b"]).is_some());
    let wh_foo_nid = lookup_path(&reader, &[b".wh.foo"]).unwrap();
    assert_eq!(reader.inode(wh_foo_nid).unwrap().mode() & 0o7777, 0o755);
    assert!(lookup_path(&reader, &[b".wh.foo", b"x"]).is_some());
    let opq_dir_nid = lookup_path(&reader, &[b"d", b".wh..wh..opq"]).unwrap();
    assert_eq!(reader.inode(opq_dir_nid).unwrap().mode() & 0o7777, 0o755);
    assert!(lookup_path(&reader, &[b"d", b".wh..wh..opq", b"y"]).is_some());
}
