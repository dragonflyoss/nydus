use std::io;

use nydus_format::erofs::{
    ErofsDirent, ErofsInode, XattrEntry, EROFS_BLOCK_SIZE, EROFS_DIRENT_SIZE, EROFS_FT_REG_FILE,
    EROFS_FT_SYMLINK, EROFS_INODE_COMPACT_SIZE, EROFS_INODE_EXTENDED_SIZE, EROFS_INODE_FLAT_INLINE,
    EROFS_INODE_FLAT_PLAIN, EROFS_INODE_LAYOUT_COMPACT, EROFS_I_VERSION_BIT,
    EROFS_XATTR_ENTRY_HEADER_SIZE, EROFS_XATTR_IBODY_HEADER_SIZE, EROFS_XATTR_LONG_PREFIX,
};
use nydus_format::utils::align_up_usize;

use super::{ErofsReader, RawDirEntry};

impl ErofsReader {
    /// Get a zero-copy inode view from the mmap.
    pub fn inode(&self, nid: u64) -> io::Result<ErofsInode<'_>> {
        self.inode_at(self.nid_to_offset(nid)?)
    }

    /// Parse the inode starting at image byte `offset`.
    pub(crate) fn inode_at(&self, offset: usize) -> io::Result<ErofsInode<'_>> {
        // A compact inode may end the image, so read only as many bytes as
        // its layout bit says it has.
        let head = self.mmap_slice(offset, EROFS_INODE_COMPACT_SIZE)?;
        let i_format = u16::from_le_bytes([head[0], head[1]]);
        let size = if (i_format >> EROFS_I_VERSION_BIT) & 1 == EROFS_INODE_LAYOUT_COMPACT {
            EROFS_INODE_COMPACT_SIZE
        } else {
            EROFS_INODE_EXTENDED_SIZE
        };
        ErofsInode::from_bytes(self.mmap_slice(offset, size)?)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    /// Size of a FLAT_INLINE inode's block-backed region; bytes past it live
    /// in the inline tail. A file ending exactly on a block boundary has no
    /// tail.
    pub(crate) fn block_region_size(inode: &ErofsInode<'_>) -> usize {
        let file_size = inode.size() as usize;
        let blk_sz = EROFS_BLOCK_SIZE as usize;
        if file_size % blk_sz == 0 && file_size > 0 {
            file_size
        } else {
            file_size - file_size % blk_sz
        }
    }

    /// Iterate directory entries without materializing the whole directory in memory.
    /// Returning `false` from the callback stops iteration.
    pub fn for_each_dir_entry<F>(
        &self,
        nid: u64,
        inode: &ErofsInode<'_>,
        mut cb: F,
    ) -> io::Result<()>
    where
        F: FnMut(u64, u8, &[u8]) -> io::Result<bool>,
    {
        self.for_each_dir_entry_from(nid, inode, 0, |entry_nid, file_type, name, _| {
            cb(entry_nid, file_type, name)
        })
    }

    /// Iterate from a logical directory byte offset, seeking directly to its block.
    /// The callback receives the next dirent's offset (or the next block / EOF
    /// after a block's last entry). Pass back the last accepted entry's offset
    /// to resume; returning `false` stops iteration without consuming the entry.
    pub fn for_each_dir_entry_from<F>(
        &self,
        nid: u64,
        inode: &ErofsInode<'_>,
        offset: u64,
        mut cb: F,
    ) -> io::Result<()>
    where
        F: FnMut(u64, u8, &[u8], u64) -> io::Result<bool>,
    {
        let dir_size = inode.size();
        if offset >= dir_size {
            return Ok(());
        }
        let block_size = EROFS_BLOCK_SIZE as u64;
        let mut pos = offset / block_size * block_size;
        let mut start = ((offset % block_size) as usize).div_ceil(EROFS_DIRENT_SIZE);

        while pos < dir_size {
            let block_len = (dir_size - pos).min(block_size) as usize;
            // Reading one block at a time also keeps FLAT_INLINE tails zero-copy.
            let data = self.read_flat_data(nid, inode, pos, block_len)?;
            let (block_data, count) = Self::dir_block(data, block_len, 0)?;

            for i in start..count {
                let (entry_nid, name) = Self::dir_block_entry(block_data, count, i)?;
                let de = ErofsDirent::from_bytes(&block_data[i * EROFS_DIRENT_SIZE..])
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

                // The kernel reports a type it does not know as DT_UNKNOWN,
                // leaving the answer to the inode's mode; take it from there.
                let file_type = match de.file_type() {
                    known @ EROFS_FT_REG_FILE..=EROFS_FT_SYMLINK => known,
                    _ => self.inode(entry_nid)?.file_type(),
                };

                let next_offset = if i + 1 < count {
                    pos + ((i + 1) * EROFS_DIRENT_SIZE) as u64
                } else {
                    pos + block_len as u64
                };

                if !cb(entry_nid, file_type, name, next_offset)? {
                    return Ok(());
                }
            }

            pos += block_len as u64;
            start = 0;
        }
        Ok(())
    }

    /// Read directory entries from a directory inode.
    pub fn read_dir(&self, nid: u64, inode: &ErofsInode<'_>) -> io::Result<Vec<RawDirEntry>> {
        let mut entries = Vec::new();
        self.for_each_dir_entry(nid, inode, |entry_nid, file_type, name| {
            entries.push(RawDirEntry {
                nid: entry_nid,
                file_type,
                name: name.to_vec(),
            });
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Looks up `name` in directory `nid` by binary search over the sorted
    /// EROFS dirents (across blocks, then within the block), matching the
    /// kernel driver. Returns `Ok(None)` when absent, or `Err(InvalidData)`
    /// when directory metadata is malformed.
    pub fn lookup_dir_entry(
        &self,
        nid: u64,
        inode: &ErofsInode<'_>,
        name: &[u8],
    ) -> io::Result<Option<u64>> {
        let dir_size = inode.size();
        if dir_size == 0 {
            return Ok(None);
        }
        let block_size = EROFS_BLOCK_SIZE as u64;
        let nblocks = dir_size.div_ceil(block_size) as usize;

        // Read one block at a time: the FLAT_INLINE block region is block-aligned,
        // so no block straddles the inline tail and every read is zero-copy.
        let block_at = |index: usize| {
            let pos = index as u64 * block_size;
            self.read_flat_data(nid, inode, pos, (dir_size - pos).min(block_size) as usize)
        };
        Self::find_dir_entry(nblocks, block_at, name)
    }

    /// Entry `index` of one directory block as `(nid, name)`. `dirent_count`
    /// must come from [`dir_block`], which bounds it by the bytes that
    /// physically fit, so the dirent casts below cannot go out of range; only
    /// the untrusted name offsets still need checking.
    fn dir_block_entry(
        block_data: &[u8],
        dirent_count: usize,
        index: usize,
    ) -> io::Result<(u64, &[u8])> {
        if index >= dirent_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("directory entry index {index} out of range ({dirent_count})"),
            ));
        }

        let block_len = block_data.len();
        let name_region_start = dirent_count.checked_mul(EROFS_DIRENT_SIZE).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "directory entry count overflow")
        })?;
        let de_off = index * EROFS_DIRENT_SIZE;
        let de = ErofsDirent::from_bytes(&block_data[de_off..])
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let nameoff = de.nameoff() as usize;
        let name_end = if index + 1 < dirent_count {
            let next = ErofsDirent::from_bytes(&block_data[(index + 1) * EROFS_DIRENT_SIZE..])
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            next.nameoff() as usize
        } else {
            let mut end = nameoff.min(block_len);
            while end < block_len && block_data[end] != 0 {
                end += 1;
            }
            end
        };

        if nameoff < name_region_start
            || nameoff >= block_len
            || name_end > block_len
            || name_end < nameoff
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt EROFS directory entry name offset",
            ));
        }

        Ok((de.nid(), &block_data[nameoff..name_end]))
    }

    /// Directory block `index` of a directory of `dir_size` bytes, with its
    /// entry count capped by what physically fits in the block.
    fn dir_block(data: &[u8], dir_size: usize, index: usize) -> io::Result<(&[u8], usize)> {
        let block_size = EROFS_BLOCK_SIZE as usize;
        let start = index * block_size;
        let end = (start + block_size).min(dir_size);
        let block_data = &data[start..end];
        if block_data.len() < EROFS_DIRENT_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "EROFS directory block shorter than one entry",
            ));
        }

        let first = ErofsDirent::from_bytes(block_data)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let count = (first.nameoff() as usize / EROFS_DIRENT_SIZE)
            .min(block_data.len() / EROFS_DIRENT_SIZE);
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt EROFS directory block with zero entries",
            ));
        }

        Ok((block_data, count))
    }

    /// Searches `nblocks` directory blocks fetched through `block_at` for `target`.
    ///
    /// Malformed directory blocks return `Err(InvalidData)` rather than `Ok(None)`
    /// so callers fail closed instead of caching a negative lookup.
    fn find_dir_entry<'a>(
        nblocks: usize,
        block_at: impl Fn(usize) -> io::Result<&'a [u8]>,
        target: &[u8],
    ) -> io::Result<Option<u64>> {
        let load_block = |index: usize| -> io::Result<(&'a [u8], usize)> {
            let data = block_at(index)?;
            Self::dir_block(data, data.len(), 0)
        };

        // Rightmost block whose first entry name is <= target.
        let (mut lo, mut hi) = (0usize, nblocks);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            let (bd, count) = load_block(mid)?;
            let (_, first_name) = Self::dir_block_entry(bd, count, 0)?;
            if first_name <= target {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        let (block_data, count) = load_block(lo)?;
        let (mut left, mut right) = (0usize, count);
        while left < right {
            let mid = left + (right - left) / 2;
            let (entry_nid, entry_name) = Self::dir_block_entry(block_data, count, mid)?;
            match entry_name.cmp(target) {
                std::cmp::Ordering::Equal => return Ok(Some(entry_nid)),
                std::cmp::Ordering::Less => left = mid + 1,
                std::cmp::Ordering::Greater => right = mid,
            }
        }
        Ok(None)
    }

    /// Returns the byte offset of `offset` within a flat block region starting at `startblk`.
    fn checked_block_offset(startblk: u64, offset: u64) -> io::Result<usize> {
        startblk
            .checked_mul(EROFS_BLOCK_SIZE as u64)
            .and_then(|base| base.checked_add(offset))
            .and_then(|pos| usize::try_from(pos).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "flat block offset overflow"))
    }

    /// Returns the byte offset of inline data after an inode header and optional extra offset.
    fn checked_inline_offset(
        inode_offset: usize,
        header_size: usize,
        extra: usize,
    ) -> io::Result<usize> {
        inode_offset
            .checked_add(header_size)
            .and_then(|base| base.checked_add(extra))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "inode inline offset overflow")
            })
    }

    /// Returns one or two mmap slices covering a flat (`FLAT_PLAIN` or `FLAT_INLINE`) read.
    ///
    /// The second slice is non-empty only when a `FLAT_INLINE` read spans the
    /// boundary between the block region and the inline tail.
    pub(crate) fn read_flat_data_slices<'a>(
        &'a self,
        nid: u64,
        inode: &ErofsInode<'_>,
        offset: u64,
        size: usize,
    ) -> io::Result<(&'a [u8], &'a [u8])> {
        match inode.data_layout() {
            EROFS_INODE_FLAT_PLAIN => {
                let data_offset = Self::checked_block_offset(inode.startblk(), offset)?;
                Ok((self.mmap_slice(data_offset, size)?, &[]))
            }
            EROFS_INODE_FLAT_INLINE => {
                let blocks_size = Self::block_region_size(inode);
                let offset_usize = usize::try_from(offset).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "flat inline offset overflow")
                })?;
                let read_end = offset_usize.checked_add(size).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "flat inline read range overflow",
                    )
                })?;

                if blocks_size == 0 || offset_usize >= blocks_size {
                    let inode_offset = self.nid_to_offset(nid)?;
                    let inline_offset = offset_usize - blocks_size;
                    let data_offset = Self::checked_inline_offset(
                        inode_offset,
                        inode.header_size() + inode.xattr_size(),
                        inline_offset,
                    )?;
                    Ok((self.mmap_slice(data_offset, size)?, &[]))
                } else if read_end <= blocks_size {
                    let data_offset = Self::checked_block_offset(inode.startblk(), offset)?;
                    Ok((self.mmap_slice(data_offset, size)?, &[]))
                } else {
                    let block_read_size = blocks_size - offset_usize;
                    let block_offset = Self::checked_block_offset(inode.startblk(), offset)?;
                    let block_data = self.mmap_slice(block_offset, block_read_size)?;

                    let inline_read_size = size - block_read_size;
                    let inode_offset = self.nid_to_offset(nid)?;
                    let inline_offset = Self::checked_inline_offset(
                        inode_offset,
                        inode.header_size() + inode.xattr_size(),
                        0,
                    )?;
                    let inline_data = self.mmap_slice(inline_offset, inline_read_size)?;
                    Ok((block_data, inline_data))
                }
            }
            layout => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("not a flat data layout: {layout}"),
            )),
        }
    }

    /// Reads flat data (`FLAT_PLAIN` or `FLAT_INLINE`) as a single mmap slice.
    pub(crate) fn read_flat_data<'a>(
        &'a self,
        nid: u64,
        inode: &ErofsInode<'_>,
        offset: u64,
        size: usize,
    ) -> io::Result<&'a [u8]> {
        let (head, tail) = self.read_flat_data_slices(nid, inode, offset, size)?;
        if !tail.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FLAT_INLINE read spans block+inline boundary, use read_flat_data_vec()",
            ));
        }
        Ok(head)
    }

    /// Reads flat data (`FLAT_PLAIN` or `FLAT_INLINE`) into an owned buffer.
    pub(crate) fn read_flat_data_vec(
        &self,
        nid: u64,
        inode: &ErofsInode<'_>,
        offset: u64,
        size: usize,
    ) -> io::Result<Vec<u8>> {
        let (head, tail) = self.read_flat_data_slices(nid, inode, offset, size)?;
        if tail.is_empty() {
            return Ok(head.to_vec());
        }

        let mut result = Vec::with_capacity(head.len() + tail.len());
        result.extend_from_slice(head);
        result.extend_from_slice(tail);
        Ok(result)
    }

    /// Read symlink target (sync, mmap-only), at most one block long.
    pub fn read_symlink(&self, nid: u64, inode: &ErofsInode<'_>) -> io::Result<Vec<u8>> {
        let size = inode.size();
        if size > EROFS_BLOCK_SIZE as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("symlink target of {size} bytes exceeds one block"),
            ));
        }
        self.read_flat_data_vec(nid, inode, 0, size as usize)
    }

    /// Reads the long xattr name prefix table declared by the superblock, as
    /// full xattr names in table order. Each record is `[le16 payload_len]
    /// [u8 base_index][infix]`, padded to 4 bytes; the payload length excludes
    /// both the length field and the padding.
    pub fn read_xattr_prefixes(&self) -> io::Result<Vec<Vec<u8>>> {
        let sb = self.superblock();
        let count = sb.xattr_prefix_count() as usize;
        if count == 0 {
            return Ok(Vec::new());
        }

        let mut prefixes = Vec::with_capacity(count);
        let mut pos = sb.xattr_prefix_start() as usize;
        for index in 0..count {
            let header = self.mmap_slice(pos, 2)?;
            let payload_len = usize::from(u16::from_le_bytes([header[0], header[1]]));
            if payload_len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("xattr prefix record {index} has an empty payload"),
                ));
            }

            let payload = self.mmap_slice(pos + 2, payload_len)?;
            let mut name = nydus_format::erofs::short_prefix(payload[0]).to_vec();
            name.extend_from_slice(&payload[1..]);
            prefixes.push(name);

            pos = align_up_usize(pos + 2 + payload_len, 4).expect("alignment overflowed");
        }

        Ok(prefixes)
    }

    /// Read all inline xattr entries for an inode, in on-disk order. An inode
    /// that references shared xattrs is an error. Long-prefix entries are
    /// resolved through the superblock prefix table.
    pub fn read_xattrs(&self, nid: u64, inode: &ErofsInode<'_>) -> io::Result<Vec<XattrEntry>> {
        let xattr_size = inode.xattr_size();
        if xattr_size == 0 {
            return Ok(Vec::new());
        }

        let inode_offset = self.nid_to_offset(nid)?;
        let xattr_offset = Self::checked_inline_offset(inode_offset, inode.header_size(), 0)?;
        let xattr_data = self.mmap_slice(xattr_offset, xattr_size)?;

        // Each shared-xattr reference after the ibody header is one u32 id.
        const SHARED_XATTR_ID_SIZE: usize = 4;
        // Entries are packed on 4-byte boundaries.
        const XATTR_ENTRY_ALIGN: usize = 4;

        // Skip the ibody header (12 bytes) and shared xattr references
        if xattr_data.len() < EROFS_XATTR_IBODY_HEADER_SIZE {
            return Ok(Vec::new());
        }

        // Fail on shared xattrs, which are not read, rather than answer without them.
        let shared_count = xattr_data[4] as usize;
        if shared_count != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "inode {nid} references {shared_count} shared xattrs, which are not supported"
                ),
            ));
        }
        let entries_start = EROFS_XATTR_IBODY_HEADER_SIZE + shared_count * SHARED_XATTR_ID_SIZE;
        if entries_start >= xattr_data.len() {
            return Ok(Vec::new());
        }

        let mut result = Vec::new();
        let mut pos = entries_start;
        while pos + EROFS_XATTR_ENTRY_HEADER_SIZE <= xattr_data.len() {
            let e_name_len = xattr_data[pos] as usize;
            let e_name_index = xattr_data[pos + 1];
            let e_value_size =
                u16::from_le_bytes([xattr_data[pos + 2], xattr_data[pos + 3]]) as usize;

            let name_start = pos + EROFS_XATTR_ENTRY_HEADER_SIZE;
            let name_end = name_start + e_name_len;
            let value_start = name_end;
            let value_end = value_start + e_value_size;

            if value_end > xattr_data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("inode {nid} has truncated inline xattr entry"),
                ));
            }

            result.push(XattrEntry {
                name_index: e_name_index,
                suffix: xattr_data[name_start..name_end].to_vec(),
                value: xattr_data[value_start..value_end].to_vec(),
            });

            // Advance to next entry (4-byte aligned)
            pos = align_up_usize(value_end, XATTR_ENTRY_ALIGN).expect("alignment overflowed");
        }

        // A long-prefix entry names its xattr through the superblock's prefix
        // table; resolve it so callers see the real name.
        if result
            .iter()
            .any(|entry| entry.name_index & EROFS_XATTR_LONG_PREFIX != 0)
        {
            let prefixes = self.read_xattr_prefixes()?;
            for entry in &mut result {
                entry.resolve_long_prefix(&prefixes);
            }
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_format::erofs::{
        ErofsInodeCompact, ErofsInodeExtended, ErofsSuperblock, EROFS_FT_DIR, EROFS_FT_REG_FILE,
        EROFS_SUPER_OFFSET,
    };
    use std::io::Write;

    fn directory_reader(data: &[u8]) -> ErofsReader {
        let block_size = EROFS_BLOCK_SIZE as usize;
        let blocks = (2 * block_size + data.len()).div_ceil(block_size) as u64;
        let superblock = ErofsSuperblock::new(0, 0, 0, 1, 0, blocks, 1, 0, 0, &[0u8; 16]).unwrap();
        let root = ErofsInodeCompact::new(
            EROFS_INODE_FLAT_PLAIN,
            0o040755,
            2,
            data.len() as u32,
            0,
            2,
            0,
            0,
            0,
        );
        let mut bootstrap = vec![0u8; 2 * block_size + data.len()];
        let offset = EROFS_SUPER_OFFSET as usize;
        bootstrap[offset..offset + superblock.as_bytes().len()]
            .copy_from_slice(superblock.as_bytes());
        bootstrap[block_size..block_size + root.as_bytes().len()].copy_from_slice(root.as_bytes());
        bootstrap[2 * block_size..].copy_from_slice(data);

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bootstrap).unwrap();
        ErofsReader::open_metadata_only(file.path()).unwrap()
    }

    #[test]
    fn inode_rejects_a_nid_whose_offset_overflows() {
        let reader = directory_reader(&[]);
        for nid in [1 << 59, u64::MAX / 32, u64::MAX] {
            let err = reader.inode(nid).unwrap_err();

            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "nid={nid}");
        }
    }

    fn xattr_ibody_reader(
        mode: u16,
        icount: u16,
        ibody_offset: usize,
        bytes: &[u8],
    ) -> ErofsReader {
        let block_size = EROFS_BLOCK_SIZE as usize;
        let superblock = ErofsSuperblock::new(0, 0, 0, 1, 0, 2, 1, 0, 0, &[0u8; 16]).unwrap();
        let mut bootstrap = vec![0u8; 2 * block_size];
        let offset = EROFS_SUPER_OFFSET as usize;
        bootstrap[offset..offset + superblock.as_bytes().len()]
            .copy_from_slice(superblock.as_bytes());

        let mut inode = ErofsInodeCompact::new(EROFS_INODE_FLAT_PLAIN, mode, 1, 0, 0, 1, 0, 0, 0);
        inode.i_xattr_icount = icount.to_le_bytes();
        let ibody = block_size + inode.as_bytes().len();
        bootstrap[block_size..ibody].copy_from_slice(inode.as_bytes());
        bootstrap[ibody + ibody_offset..ibody + ibody_offset + bytes.len()].copy_from_slice(bytes);

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bootstrap).unwrap();
        ErofsReader::open_metadata_only(file.path()).unwrap()
    }

    #[test]
    fn read_xattrs_rejects_an_inode_that_references_shared_xattrs() {
        let reader = xattr_ibody_reader(0o040755, 2, 4, &[1]);
        let inode = reader.inode(0).unwrap();

        let err = reader.read_xattrs(0, &inode).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_symlink_rejects_a_target_longer_than_one_block() {
        let reader = directory_reader(&[]);
        for size in [EROFS_BLOCK_SIZE as u64 + 1, (1 << 46) + 1, u64::MAX] {
            let symlink = ErofsInodeExtended::new(
                EROFS_INODE_FLAT_INLINE,
                0o120777,
                0,
                size,
                1,
                0,
                0,
                0,
                0,
                0,
                1,
            );
            let inode = ErofsInode::from_bytes(symlink.as_bytes()).unwrap();

            let err = reader.read_symlink(0, &inode).unwrap_err();

            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "size={size}");
        }
    }

    #[test]
    fn directory_iteration_seeks_past_previous_blocks_and_entries() {
        let block_size = EROFS_BLOCK_SIZE as usize;
        let mut data = vec![0; block_size + 39];
        for (index, nameoff) in [37, 36, 38].into_iter().enumerate() {
            let entry = ErofsDirent::new(index as u64 + 1, nameoff, EROFS_FT_REG_FILE);
            let start = block_size + index * EROFS_DIRENT_SIZE;
            data[start..start + EROFS_DIRENT_SIZE].copy_from_slice(entry.as_bytes());
        }
        data[block_size + 38] = b'z';
        let reader = directory_reader(&data);
        let inode = reader.inode(0).unwrap();
        for offset in [0, block_size as u64] {
            let err = reader
                .for_each_dir_entry_from(0, &inode, offset, |_, _, _, _| {
                    panic!("malformed entry must not reach the callback")
                })
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        let mut seen = Vec::new();
        reader
            .for_each_dir_entry_from(
                0,
                &inode,
                (block_size + 2 * EROFS_DIRENT_SIZE) as u64,
                |nid, ft, name, next| {
                    seen.push((nid, ft, name.to_vec(), next));
                    Ok(true)
                },
            )
            .unwrap();
        assert_eq!(
            seen,
            vec![(3, EROFS_FT_REG_FILE, b"z".to_vec(), inode.size())]
        );
    }

    #[test]
    fn directory_iteration_takes_unknown_dirent_types_from_the_inode_mode() {
        for file_type in [0, 99] {
            let mut data = ErofsDirent::new(0, EROFS_DIRENT_SIZE as u16, file_type)
                .as_bytes()
                .to_vec();
            data.push(b'd');
            let reader = directory_reader(&data);
            let entries = reader.read_dir(0, &reader.inode(0).unwrap()).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].file_type, EROFS_FT_DIR);
        }
    }

    #[test]
    fn directory_iteration_handles_empty_and_invalid_blocks() {
        let mut overlapping_nameoff = Vec::new();
        overlapping_nameoff
            .extend_from_slice(ErofsDirent::new(1, 24, EROFS_FT_REG_FILE).as_bytes());
        overlapping_nameoff
            .extend_from_slice(ErofsDirent::new(2, 12, EROFS_FT_REG_FILE).as_bytes());
        overlapping_nameoff.extend_from_slice(b"ab");

        let test_cases = vec![
            vec![],
            vec![0; EROFS_DIRENT_SIZE - 1],
            vec![0; EROFS_DIRENT_SIZE],
            ErofsDirent::new(1, u16::MAX, EROFS_FT_REG_FILE)
                .as_bytes()
                .to_vec(),
            overlapping_nameoff,
        ];

        for data in test_cases {
            let reader = directory_reader(&data);
            let inode = reader.inode(0).unwrap();
            let result = reader.for_each_dir_entry_from(0, &inode, 0, |_, _, _, _| {
                panic!("empty or invalid directory must not yield entries")
            });

            if data.is_empty() {
                result.unwrap();
                assert_eq!(reader.lookup_dir_entry(0, &inode, b"a").unwrap(), None);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert_eq!(
                    reader.lookup_dir_entry(0, &inode, b"a").unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
    }

    #[test]
    fn read_xattrs_rejects_truncated_inline_entry() {
        let mut entry = [0u8; 4];
        entry[0] = 1;
        entry[1] = nydus_format::erofs::EROFS_XATTR_INDEX_USER;
        entry[2..4].copy_from_slice(&10u16.to_le_bytes());

        let reader = xattr_ibody_reader(0o100644, 2, EROFS_XATTR_IBODY_HEADER_SIZE, &entry);
        let inode = reader.inode(0).unwrap();

        let err = reader.read_xattrs(0, &inode).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
