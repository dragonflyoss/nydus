//! Integration tests for multi-layer EROFS bootstrap merging (`nydus::build::merge`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crc32c::crc32c_append;

use nydus::build::merge::{merge_image, WhiteoutSpec};
use nydus::build::{
    build_image, build_image_from_tar_layer, BuildImageOptions, ChunkDedupStats, NativeLayout,
};
use nydus_backend::Local;
use nydus_core::build::bootstrap::FLATTENED_BLOB_ALIGNMENT;
use nydus_core::build::inode::packed_inode;
use nydus_core::{BlobId, CacheOptions, ErofsReader, Metrics};
use nydus_error::{Error, Result};
use nydus_format::blob::{
    finish_full_blob, BlobFooter, BlobMetadataCompressor, BlobMetadataDigester,
};
use nydus_format::erofs::{
    ErofsSuperblock, XattrEntry, ZErofsCompressor, ZErofsLclusterIndex, EROFS_BLOB_ID_SIZE,
    EROFS_BLOCK_SIZE, EROFS_FT_DIR, EROFS_FT_REG_FILE, EROFS_INODE_COMPRESSED_FULL,
    EROFS_SUPER_OFFSET, Z_EROFS_FRAGMENT_INODE_FLAG, Z_EROFS_LCLUSTER_INDEX_SIZE,
    Z_EROFS_LCLUSTER_TYPE_NONHEAD, Z_EROFS_LI_D0_CBLKCNT, Z_EROFS_LI_LCLUSTER_TYPE_MASK,
    Z_EROFS_MAP_HEADER_SIZE,
};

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

fn assert_same_algorithm_merge_contents(algorithm: ZErofsCompressor) {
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

        let reader = open_merged(directory.path(), &bootstrap, &format!("cache-{reverse}"));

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
    assert_same_algorithm_merge_contents(ZErofsCompressor::Lz4);
}

#[test]
fn merge_same_algorithm_zstd_preserves_contents_and_packed_deltas() {
    assert_same_algorithm_merge_contents(ZErofsCompressor::Zstd);
}

#[test]
fn merge_accepts_full_blob_when_file_size_matches_primary_image() {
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
        finish_full_blob(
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
    let merge_source = dir
        .path()
        .join(BlobId::new([0x11; EROFS_BLOB_ID_SIZE]).to_hex());
    fs::write(&merge_source, blob).unwrap();

    let reader = ErofsReader::open_metadata_only(&merge_source).unwrap();
    assert_eq!(reader.superblock().blocks(), u64::from(file_blocks));
    assert!(reader.blob_infos().unwrap()[0].blocks > 0);
    let mut merged = Vec::new();
    merge_image(&[merge_source], WhiteoutSpec::Oci, &mut merged).unwrap();
    assert!(!merged.is_empty());
}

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

fn lcluster_addrs(tail: &[u8], size: u64) -> Vec<Option<u32>> {
    tail[Z_EROFS_MAP_HEADER_SIZE + 8..]
        .chunks_exact(8)
        .enumerate()
        .map(|(i, index)| {
            let index = ZErofsLclusterIndex::from_bytes(index).unwrap();
            index.addresses_data(i, size).then_some(index.blkaddr())
        })
        .collect()
}

#[test]
fn z_layers_merge_into_one_device_table_with_relocated_addresses() {
    let dir = tempfile::tempdir().unwrap();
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
        let footer = BlobFooter::from_blob_path(&blob_path).unwrap();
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
        .filter(|entry| !entry.is_dot())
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
    for (name, info) in [
        (&b"big_lower"[..], &infos[0]),
        (&b"big_upper"[..], &infos[1]),
    ] {
        let (size, tail) = lookup(name);
        assert_eq!(size, 100_000);
        let addrs = lcluster_addrs(&tail, size);
        assert_eq!(addrs.len(), 25);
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
    let fragment_offset = |name: &[u8]| {
        let (_, tail) = lookup(name);
        assert_eq!(tail.len(), Z_EROFS_MAP_HEADER_SIZE);
        let head = u64::from_le_bytes(tail.try_into().unwrap());
        assert_ne!(head & Z_EROFS_FRAGMENT_INODE_FLAG, 0);
        head ^ Z_EROFS_FRAGMENT_INODE_FLAG
    };
    assert_eq!(fragment_offset(b"small_lower"), 0);
    assert_eq!(fragment_offset(b"small_upper"), layer_packed_sizes[0]);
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
            let image = build_image_from_tar_layer(&options, tar_path, &mut blob_bytes).unwrap();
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
        let mut builder = tar::Builder::new(file);

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_mode(0o700);
        dir_header.set_uid(1000);
        dir_header.set_gid(1001);
        dir_header.set_size(0);
        dir_header.set_mtime(1_700_000_000);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, "d1/", std::io::empty())
            .unwrap();

        let mut file_header = tar::Header::new_gnu();
        file_header.set_entry_type(tar::EntryType::Regular);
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
fn merge_image_deduplicates_chunks_across_layers() {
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

        let reader = open_merged(directory.path(), &bootstrap, "cache");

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

fn append_tar_dir(builder: &mut tar::Builder<fs::File>, path: &str, mode: u32) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Directory);
    hdr.set_mode(mode);
    hdr.set_size(0);
    hdr.set_mtime(1_700_000_000);
    hdr.set_cksum();
    builder
        .append_data(&mut hdr, path, std::io::empty())
        .unwrap();
}

fn append_tar_file(builder: &mut tar::Builder<fs::File>, path: &str, data: &[u8]) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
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
        Arc::new(Local::new(blob_dir.to_path_buf(), Arc::new(Metrics::new()))),
        Some(&blob_dir.join(cache_name)),
        None,
        CacheOptions::default(),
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
        let (_, got) = merged_file(&reader, name);
        assert_eq!(got, expected);
    }

    let all_empty = merge_to_bootstrap_bytes(&[empty1, empty2], WhiteoutSpec::Oci).unwrap();
    let all_empty_path = dir.path().join("empty.bootstrap");
    fs::write(&all_empty_path, &all_empty).unwrap();
    let empty_reader = ErofsReader::open_metadata_only(&all_empty_path).unwrap();
    assert!(empty_reader.blob_infos().unwrap().is_empty());
}

#[test]
fn merge_packed_inode_multi_block_and_extended_size_boundary() {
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
        let (_, got) = merged_file(&reader, name.as_bytes());
        assert_eq!(&got, data, "fragment mismatch for {name}");
    }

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
        let mut b = tar::Builder::new(fs::File::create(&lower_tar).unwrap());
        append_tar_dir(&mut b, "b/", 0o755);
        append_tar_dir(&mut b, "b/x/", 0o755);
        append_tar_file(&mut b, "b/keep", b"gone");
        b.finish().unwrap();
    }
    let late_wh_tar = dir.path().join("late_wh.tar");
    {
        let mut b = tar::Builder::new(fs::File::create(&late_wh_tar).unwrap());
        append_tar_file(&mut b, "b/.wh.x", b"");
        append_tar_file(&mut b, ".wh.b", b"");
        b.finish().unwrap();
    }
    let wh_before_implicit_tar = dir.path().join("wh_before_implicit.tar");
    {
        let mut b = tar::Builder::new(fs::File::create(&wh_before_implicit_tar).unwrap());
        append_tar_file(&mut b, ".wh.b", b"");
        append_tar_file(&mut b, "b/new", b"ok");
        b.finish().unwrap();
    }

    let r0 = merge_native_tar_layers(dir.path(), &[&late_wh_tar]);
    assert!(lookup_path(&r0, &[b"b"]).is_none());
    let r0_imp = merge_native_tar_layers(dir.path(), &[&wh_before_implicit_tar]);
    assert!(lookup_path(&r0_imp, &[b"b", b"new"]).is_some());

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
    let dir = tempfile::tempdir().unwrap();
    let frag_payload = chunk_test_data(5000, 7);
    let big_payload = chunk_test_data(80_000, 9);
    let layer_a_tar = dir.path().join("a.tar");
    {
        let mut b = tar::Builder::new(fs::File::create(&layer_a_tar).unwrap());
        append_tar_file(&mut b, "frag", &frag_payload);
        let mut link_hdr = tar::Header::new_gnu();
        link_hdr.set_entry_type(tar::EntryType::Link);
        link_hdr.set_mode(0o644);
        link_hdr.set_size(0);
        link_hdr.set_mtime(1_700_000_000);
        b.append_link(&mut link_hdr, "frag_link", "frag").unwrap();
        append_tar_file(&mut b, "big", &big_payload);
        b.finish().unwrap();
    }
    let wh_tar = dir.path().join("wh.tar");
    {
        let mut b = tar::Builder::new(fs::File::create(&wh_tar).unwrap());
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
        let image = build_image_from_tar_layer(&options, tar_path, &mut blob_bytes).unwrap();
        let path = dir.path().join(hex::encode(image.full_blob_digest));
        fs::write(&path, &blob_bytes).unwrap();
        path
    };

    let blob_a = build_tar(&layer_a_tar);
    let blob_wh = build_tar(&wh_tar);
    let merged =
        merge_to_bootstrap_bytes(&[blob_a.clone(), blob_wh, blob_a], WhiteoutSpec::Oci).unwrap();
    let boot_path = dir.path().join("sandwich.boot");
    fs::write(&boot_path, &merged).unwrap();
    let reader = open_merged(dir.path(), &boot_path, "sandwich-cache");
    assert_eq!(reader.blob_infos().unwrap().len(), 1);

    let (frag_nid, got_frag) = merged_file(&reader, b"frag");
    let frag_link_nid = lookup_path(&reader, &[b"frag_link"]).unwrap();
    assert_eq!(
        frag_nid, frag_link_nid,
        "reintroduced hardlinks must share one nid"
    );
    assert_eq!(reader.inode(frag_nid).unwrap().nlink(), 2);
    assert_eq!(got_frag, frag_payload);

    let (_, got_big) = merged_file(&reader, b"big");
    assert_eq!(got_big, big_payload);
}

#[test]
fn merge_erofs_none_skips_empty_layers() {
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
fn merge_handles_nonempty_whiteout_dirs_and_ignores_root_opaque() {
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
