use crc32c::crc32c_append;
use nydus_error::{Error, Result};
use nydus_format::erofs::{
    ErofsDeviceSlot, ErofsSuperblock, ZErofsComprCfgs, EROFS_BLOCK_SIZE, EROFS_DEVICESLOT_SIZE,
    EROFS_FEATURE_COMPAT_ISHARE_XATTRS, EROFS_FEATURE_COMPAT_MTIME,
    EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX, EROFS_FEATURE_COMPAT_SB_CHKSUM,
    EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER, EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
    EROFS_FEATURE_INCOMPAT_COMPR_CFGS, EROFS_FEATURE_INCOMPAT_DEVICE_TABLE,
    EROFS_FEATURE_INCOMPAT_FRAGMENTS, EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES,
    EROFS_FEATURE_INCOMPAT_ZERO_PADDING, EROFS_FINGERPRINT_XATTR_PREFIX_ID, EROFS_SB_BASE_SIZE,
    EROFS_SUPER_OFFSET, EROFS_UUID_SIZE,
};
use nydus_format::utils::SHA256_DIGEST_SIZE;
#[cfg(test)]
use std::io::Write;
use std::mem;

/// Write the complete EROFS image file.
///
/// Image layout:
///   Block 0:        [1024 zeros] [superblock 128B] [device table start ...]
///   Block 1..N:     [device table continued, if it overflows block 0]
///   Block N (meta_blkaddr)+: metadata area (inodes + directory data)
///
/// The device table is placed right after the superblock and may span several
/// blocks when an image references many external blobs (for example a deep
/// multi-layer merge). `meta_blkaddr` is pushed past the device table so the two
/// regions never overlap. For images with up to 23 device slots the table fits
/// in block 0 and `meta_blkaddr` stays 1, matching the previous layout.
#[allow(clippy::too_many_arguments)]
/// Streaming variant of [`fill_image_head`], kept for tests: writes the head
/// region followed by the block-padded metadata area.
#[cfg(test)]
pub(crate) fn write_image(
    image: &mut impl Write,
    metadata_buf: &[u8],
    root_nid: u16,
    total_inodes: u64,
    epoch: u64,
    device_slots: &[ErofsDeviceSlot],
    uuid: &[u8; EROFS_UUID_SIZE],
) -> Result<()> {
    let block_size = EROFS_BLOCK_SIZE as usize;
    let meta_blkaddr = device_table_meta_blkaddr(device_slots.len())?;
    let head_size = meta_blkaddr as usize * block_size;

    let mut head = vec![0u8; head_size];
    fill_image_head(
        &mut head,
        metadata_buf.len(),
        root_nid,
        total_inodes,
        epoch,
        device_slots,
        uuid,
        ZErofsComprCfgs::default(),
        None,
        None,
    )?;
    image.write_all(&head)?;

    // --- Metadata blocks ---
    image.write_all(metadata_buf)?;

    let remainder = metadata_buf.len() % block_size;
    if remainder != 0 {
        let pad = vec![0u8; block_size - remainder];
        image.write_all(&pad)?;
    }

    Ok(())
}

/// Fill the image head region (superblock, device table, checksum) in place
/// at the start of `image_buf`, which must hold at least the head region.
/// `metadata_len` is the size of the metadata area that follows the head
/// (see [`head_layout`]). When `z_cfgs` declares a compressor, the z_erofs
/// incompat features and compression configs are written. `packed_nid`
/// declares the FRAGMENTS feature and the packed inode. `ishare_prefix` is the
/// absolute byte offset of the long xattr prefix table in the image; when
/// given, the superblock declares the plain prefix table and the ishare
/// fingerprint prefix id.
///
/// The block count covers the bootstrap alone, as `mkfs.erofs --blobdev`
/// writes it: the kernel adds the blocks of every device slot for `statfs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fill_image_head(
    image_buf: &mut [u8],
    metadata_len: usize,
    root_nid: u16,
    total_inodes: u64,
    epoch: u64,
    device_slots: &[ErofsDeviceSlot],
    uuid: &[u8; EROFS_UUID_SIZE],
    z_cfgs: ZErofsComprCfgs,
    packed_nid: Option<u64>,
    ishare_prefix: Option<u64>,
) -> Result<()> {
    let z_erofs = !z_cfgs.is_empty();
    let block_size = EROFS_BLOCK_SIZE as usize;
    let (devslot_offset, meta_blkaddr) = head_layout(device_slots.len(), z_erofs)?;
    let meta_blocks = metadata_len.div_ceil(block_size);
    let total_block_count = (meta_blkaddr as u64)
        .checked_add(meta_blocks as u64)
        .ok_or_else(|| Error::Overflow("bootstrap block count overflow".to_string()))?;

    let mut feature_compat = EROFS_FEATURE_COMPAT_MTIME | EROFS_FEATURE_COMPAT_SB_CHKSUM;
    let mut feature_incompat =
        EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE;
    if ishare_prefix.is_some() {
        feature_compat |= EROFS_FEATURE_COMPAT_PLAIN_XATTR_PFX | EROFS_FEATURE_COMPAT_ISHARE_XATTRS;
        feature_incompat |= EROFS_FEATURE_INCOMPAT_XATTR_PREFIXES;
    }
    if z_erofs {
        feature_incompat |= EROFS_FEATURE_INCOMPAT_ZERO_PADDING
            | EROFS_FEATURE_INCOMPAT_BIG_PCLUSTER
            | EROFS_FEATURE_INCOMPAT_COMPR_CFGS;
    }
    if packed_nid.is_some() {
        if !z_erofs {
            return Err(Error::InvalidParameter(
                "fragments require z_erofs compression".to_string(),
            ));
        }
        feature_incompat |= EROFS_FEATURE_INCOMPAT_FRAGMENTS;
    }

    let devt_slotoff: u16 = if device_slots.is_empty() {
        0
    } else {
        u16::try_from(devslot_offset / EROFS_DEVICESLOT_SIZE)
            .map_err(|_| Error::Overflow("device table offset exceeds u16 slots".to_string()))?
    };

    let mut sb = ErofsSuperblock::new(
        feature_compat,
        feature_incompat,
        root_nid,
        total_inodes,
        epoch,
        total_block_count,
        meta_blkaddr,
        device_slots.len() as u16,
        devt_slotoff,
        uuid,
    )?;
    if z_erofs {
        sb.set_available_compr_algs(z_cfgs.available_compr_algs());
    }
    if let Some(nid) = packed_nid {
        sb.set_packed_nid(nid);
    }
    if let Some(offset) = ishare_prefix {
        // One record in the plain prefix table, naming the ishare fingerprint
        // xattr; `EROFS_FINGERPRINT_XATTR_PREFIX_ID` is its index.
        sb.set_xattr_prefixes(1, offset)?;
        sb.set_ishare_xattr_prefix_id(EROFS_FINGERPRINT_XATTR_PREFIX_ID);
    }
    let sb_offset = EROFS_SUPER_OFFSET as usize;
    image_buf[sb_offset..sb_offset + EROFS_SB_BASE_SIZE].copy_from_slice(sb.as_bytes());

    if z_erofs {
        // COMPR_CFGS records right after the superblock, one per declared
        // algorithm. The device table starts one slot later (see
        // [`head_layout`]), which leaves room for every record.
        let cfg_offset = sb_offset + EROFS_SB_BASE_SIZE;
        let cfg = z_cfgs.to_bytes();
        image_buf[cfg_offset..cfg_offset + cfg.len()].copy_from_slice(&cfg);
    }

    let device_table_end = devslot_offset + device_slots.len() * EROFS_DEVICESLOT_SIZE;
    if device_table_end > meta_blkaddr as usize * block_size {
        return Err(Error::InvalidImage(
            "device table does not fit in the reserved metadata head region".to_string(),
        ));
    }

    for (index, devslot) in device_slots.iter().enumerate() {
        let start = devslot_offset + index * EROFS_DEVICESLOT_SIZE;
        let end = start + EROFS_DEVICESLOT_SIZE;
        image_buf[start..end].copy_from_slice(devslot.as_bytes());
    }

    write_erofs_superblock_checksum(image_buf)
}

/// Compute the block address at which the inode metadata region starts.
///
/// The device table is laid out immediately after the superblock, at byte
/// `EROFS_SUPER_OFFSET + EROFS_SB_BASE_SIZE` (1152). The metadata must start on
/// the first block boundary at or after the end of the device table so the two
/// regions never overlap. With up to 23 device slots the table fits in block 0
/// and this returns 1, preserving the original layout.
#[cfg(test)]
pub(crate) fn device_table_meta_blkaddr(device_count: usize) -> Result<u32> {
    Ok(head_layout(device_count, false)?.1)
}

/// Byte offset of the device table and the number of head blocks it makes
/// the metadata region skip. z_erofs images carry the COMPR_CFGS records
/// right after the superblock, so their device table starts one slot later
/// (byte 1280, `devt_slotoff` 10) like mkfs.erofs lays it out.
pub(crate) fn head_layout(device_count: usize, z_erofs: bool) -> Result<(usize, u32)> {
    if device_count > u16::MAX as usize {
        return Err(Error::Overflow("device count exceeds u16".to_string()));
    }
    let block_size = EROFS_BLOCK_SIZE as usize;
    let devslot_offset = EROFS_SUPER_OFFSET as usize
        + EROFS_SB_BASE_SIZE
        + if z_erofs { EROFS_DEVICESLOT_SIZE } else { 0 };
    let table_end = devslot_offset
        + device_count
            .checked_mul(EROFS_DEVICESLOT_SIZE)
            .ok_or_else(|| Error::Overflow("device table size overflow".to_string()))?;
    let blocks = table_end.div_ceil(block_size).max(1);
    let blocks = u32::try_from(blocks)
        .map_err(|_| Error::Overflow("metadata block address exceeds u32".to_string()))?;
    Ok((devslot_offset, blocks))
}

/// Derives a deterministic RFC 9562 version 8 UUID from the SHA-256 digest of
/// an image rendered with a zero UUID.
///
/// OverlayFS matches the file handle stored on a copied-up file
/// (`trusted.overlay.origin`) to a lower filesystem by superblock UUID, and an
/// EROFS file handle is a nid. Without a per-image UUID, reusing an upper
/// directory over another image resolves copied-up handles to unrelated inodes
/// in the new image.
pub(crate) fn derive_image_uuid(digest: [u8; SHA256_DIGEST_SIZE]) -> [u8; EROFS_UUID_SIZE] {
    let mut uuid = [0u8; EROFS_UUID_SIZE];
    uuid.copy_from_slice(&digest[..EROFS_UUID_SIZE]);

    // Stamp RFC 9562 version 8 and variant 1 bits so the UUID is valid and
    // can never collapse to the nil UUID.
    uuid[6] = (uuid[6] & 0x0f) | 0x80;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;

    uuid
}

/// Writes `uuid` into the EROFS superblock at the start of `head` and
/// refreshes the superblock checksum.
pub(crate) fn write_erofs_superblock_uuid(
    head: &mut [u8],
    uuid: &[u8; EROFS_UUID_SIZE],
) -> Result<()> {
    let sb_offset = EROFS_SUPER_OFFSET as usize;
    if head.len() < EROFS_BLOCK_SIZE as usize {
        return Err(Error::InvalidImage(
            "image block is too small for EROFS superblock uuid".to_string(),
        ));
    }

    let uuid_offset = sb_offset + mem::offset_of!(ErofsSuperblock, uuid);
    head[uuid_offset..uuid_offset + EROFS_UUID_SIZE].copy_from_slice(uuid);
    write_erofs_superblock_checksum(head)
}

pub(crate) fn write_erofs_superblock_checksum(head: &mut [u8]) -> Result<()> {
    let sb_offset = EROFS_SUPER_OFFSET as usize;
    let block_size = EROFS_BLOCK_SIZE as usize;
    if head.len() < block_size {
        return Err(Error::InvalidImage(
            "image block is too small for EROFS superblock checksum".to_string(),
        ));
    }

    // The EROFS superblock checksum covers only block 0 from the superblock
    // offset to the end of that block, regardless of how far the device table
    // (and therefore the metadata region) extends afterwards.
    //
    // The Linux kernel verifies it with `crc32c(~0, dsb, EROFS_BLKSIZ -
    // EROFS_SUPER_OFFSET)`, where kernel `crc32c()` is the bare `__crc32c_le`
    // running CRC WITHOUT the trailing one's-complement. The `crc32c` crate's
    // `crc32c(data)` (== `crc32c_append(0, data)`) applies the standard final
    // XOR, so the kernel value is its bitwise complement. Store `!crc32c(..)`
    // so the guest kernel accepts the image (otherwise erofs mount fails with
    // EBADMSG / "Bad message").
    let checksum_offset = sb_offset + 4;
    head[checksum_offset..checksum_offset + 4].fill(0);
    let crc32 = !crc32c_append(0u32, &head[sb_offset..block_size]);
    head[checksum_offset..checksum_offset + 4].copy_from_slice(&crc32.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_format::erofs::EROFS_BLOB_ID_SIZE;

    #[test]
    fn image_head_checks_fields_without_limiting_aggregate_ranges() {
        let mut head = vec![0; EROFS_BLOCK_SIZE as usize];
        let slots = [ErofsDeviceSlot::with_blob_id_and_mapped_blkaddr(
            u32::MAX as u64,
            &[0; EROFS_BLOB_ID_SIZE],
            u32::MAX as u64,
        )
        .unwrap()];
        fill_image_head(
            &mut head,
            0,
            0,
            1,
            0,
            &slots,
            &[0; 16],
            ZErofsComprCfgs::default(),
            None,
            None,
        )
        .unwrap();
        let offset = EROFS_SUPER_OFFSET as usize + 80;
        assert_eq!(
            u32::from_le_bytes(head[offset..offset + 4].try_into().unwrap()),
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | EROFS_FEATURE_INCOMPAT_DEVICE_TABLE
        );
        let maximum_metadata = (u32::MAX as usize - 1) * EROFS_BLOCK_SIZE as usize;
        fill_image_head(
            &mut head,
            maximum_metadata,
            0,
            1,
            0,
            &[],
            &[0; 16],
            ZErofsComprCfgs::default(),
            None,
            None,
        )
        .unwrap();
        let before = head.clone();
        assert!(fill_image_head(
            &mut head,
            maximum_metadata + 1,
            0,
            1,
            0,
            &[],
            &[0; 16],
            ZErofsComprCfgs::default(),
            None,
            None,
        )
        .is_err());
        assert_eq!(head, before);
        assert!(device_table_meta_blkaddr(u16::MAX as usize + 1).is_err());
    }

    #[test]
    fn write_image_sets_erofs_superblock_checksum() {
        let mut image = Vec::new();
        write_image(&mut image, &[], 0, 1, 0, &[], &[0u8; 16]).unwrap();

        let sb_offset = EROFS_SUPER_OFFSET as usize;
        let feature_compat =
            u32::from_le_bytes(image[sb_offset + 8..sb_offset + 12].try_into().unwrap());
        let checksum = u32::from_le_bytes(image[sb_offset + 4..sb_offset + 8].try_into().unwrap());
        let mut checksum_bytes = image[sb_offset..EROFS_BLOCK_SIZE as usize].to_vec();
        checksum_bytes[4..8].fill(0);

        assert_ne!(checksum, 0);
        assert_eq!(
            feature_compat,
            EROFS_FEATURE_COMPAT_MTIME | EROFS_FEATURE_COMPAT_SB_CHKSUM
        );
        assert_eq!(checksum, !crc32c_append(0u32, &checksum_bytes));
    }

    #[test]
    fn device_table_meta_blkaddr_grows_with_device_count() {
        // 1152 bytes of head precede the device table. (4096 - 1152) / 128 = 23
        // slots fit in block 0; the 24th pushes metadata to block 2.
        assert_eq!(device_table_meta_blkaddr(0).unwrap(), 1);
        assert_eq!(device_table_meta_blkaddr(1).unwrap(), 1);
        assert_eq!(device_table_meta_blkaddr(23).unwrap(), 1);
        assert_eq!(device_table_meta_blkaddr(24).unwrap(), 2);
        // (4096*2 - 1152) / 128 = 55 slots fit in two blocks; 56 needs a third.
        assert_eq!(device_table_meta_blkaddr(55).unwrap(), 2);
        assert_eq!(device_table_meta_blkaddr(56).unwrap(), 3);
    }

    #[test]
    fn write_image_places_large_device_table_across_blocks() {
        let block_size = EROFS_BLOCK_SIZE as usize;
        // 30 slots overflow block 0, so metadata starts at block 2.
        let device_slots: Vec<ErofsDeviceSlot> = (0..30)
            .map(|index| {
                ErofsDeviceSlot::with_blob_id(index as u64 + 1, &[index as u8; EROFS_BLOB_ID_SIZE])
                    .unwrap()
            })
            .collect();

        let mut image = Vec::new();
        write_image(&mut image, &[0u8; 64], 0, 1, 0, &device_slots, &[0u8; 16]).unwrap();

        let sb_offset = EROFS_SUPER_OFFSET as usize;
        let meta_blkaddr =
            u32::from_le_bytes(image[sb_offset + 40..sb_offset + 44].try_into().unwrap());
        assert_eq!(meta_blkaddr, 2);

        // The superblock checksum still covers only block 0.
        let checksum = u32::from_le_bytes(image[sb_offset + 4..sb_offset + 8].try_into().unwrap());
        let mut block0 = image[sb_offset..block_size].to_vec();
        block0[4..8].fill(0);
        assert_eq!(checksum, !crc32c_append(0u32, &block0));

        // The last device slot lands in block 1, beyond block 0.
        let devslot_offset = sb_offset + EROFS_SB_BASE_SIZE;
        let last_slot_start = devslot_offset + 29 * EROFS_DEVICESLOT_SIZE;
        assert!(last_slot_start >= block_size);
        assert_eq!(
            &image[last_slot_start..last_slot_start + EROFS_DEVICESLOT_SIZE],
            device_slots[29].as_bytes()
        );

        // Metadata begins exactly at meta_blkaddr.
        assert_eq!(image[meta_blkaddr as usize * block_size], 0u8);
        assert_eq!(image.len() % block_size, 0);
    }

    #[test]
    fn derive_image_uuid_sets_rfc9562_v8_bits_and_is_never_nil() {
        let zero_uuid = derive_image_uuid([0u8; SHA256_DIGEST_SIZE]);
        assert_ne!(zero_uuid, [0u8; EROFS_UUID_SIZE]);
        assert_eq!(zero_uuid[6] >> 4, 8);
        assert_eq!(zero_uuid[8] >> 6, 0b10);

        let first_digest = [0x11u8; SHA256_DIGEST_SIZE];
        let second_digest = [0x22u8; SHA256_DIGEST_SIZE];
        let first_uuid = derive_image_uuid(first_digest);
        assert_eq!(first_uuid, derive_image_uuid(first_digest));
        assert_ne!(first_uuid, derive_image_uuid(second_digest));
        assert_eq!(first_uuid[6] >> 4, 8);
        assert_eq!(first_uuid[8] >> 6, 0b10);
    }

    #[test]
    fn write_erofs_superblock_uuid_updates_uuid_and_checksum() {
        let mut head = vec![0u8; EROFS_BLOCK_SIZE as usize];
        fill_image_head(
            &mut head,
            0,
            0,
            1,
            0,
            &[],
            &[0u8; EROFS_UUID_SIZE],
            ZErofsComprCfgs::default(),
            None,
            None,
        )
        .unwrap();

        let uuid = derive_image_uuid([0xabu8; SHA256_DIGEST_SIZE]);
        write_erofs_superblock_uuid(&mut head, &uuid).unwrap();

        let sb_offset = EROFS_SUPER_OFFSET as usize;
        let superblock = ErofsSuperblock::from_bytes(&head[sb_offset..]).unwrap();
        assert_eq!(superblock.uuid, uuid);

        let checksum = u32::from_le_bytes(head[sb_offset + 4..sb_offset + 8].try_into().unwrap());
        let mut checksum_bytes = head[sb_offset..EROFS_BLOCK_SIZE as usize].to_vec();
        checksum_bytes[4..8].fill(0);
        assert_eq!(checksum, !crc32c_append(0u32, &checksum_bytes));

        let mut short_head = vec![0u8; EROFS_BLOCK_SIZE as usize - 1];
        assert!(write_erofs_superblock_uuid(&mut short_head, &uuid).is_err());
    }
}
