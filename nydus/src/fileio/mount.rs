// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! EROFS mount of the exported flattened image file.

use std::ffi::CString;
use std::path::Path;

use nydus_error::{Context, Result};

use crate::mount::{path_cstring, ErofsMountOptions};

/// Mount the exported image file at `mountpoint` as read-only EROFS.
///
/// The source is a regular file, so `get_tree_bdev` fails with `-ENOTBLK` and
/// the kernel falls back to file-backed mode (`CONFIG_EROFS_FS_BACKED_BY_FILE`,
/// Linux >= 6.12), reading it through the VFS — which is what routes cold
/// ranges back to the FUSE export.
///
/// `direct_io` adds the `directio` option, which makes EROFS submit data reads
/// with `IOCB_DIRECT` so the export's own page cache stays empty. Every byte
/// EROFS reads is cached again against the inode the application reads, so
/// without it the image is held twice; measured on a 16 MiB read, the export
/// accumulated 16.2 MiB that `directio` reduces to zero. It costs roughly 30%
/// on cold reads, because each read becomes a FUSE round trip with no
/// intervening readahead, and nothing on warm reads. Metadata is unaffected
/// either way: `erofs_bread` resolves it through `read_mapping_folio`, which
/// the option does not touch.
///
/// `erofs_options` is the validated admin-supplied option list, e.g.
/// `inode_share,domain_id=example`; an explicit `directio`/`nodirectio` there
/// wins over the `direct_io` default.
pub fn mount_image_file(
    image: &Path,
    mountpoint: &Path,
    direct_io: bool,
    erofs_options: &ErofsMountOptions,
) -> Result<()> {
    let source = path_cstring(image, "image file")?;
    let target = path_cstring(mountpoint, "mountpoint")?;
    let fs_type = CString::new("erofs").expect("erofs has no interior NUL");
    let options = build_options(direct_io, erofs_options)?;

    let ret = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fs_type.as_ptr(),
            libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
            options
                .as_ref()
                .map_or(std::ptr::null(), |opts| opts.as_ptr().cast()),
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to mount {} at {} as erofs (needs Linux >= 6.12 with CONFIG_EROFS_FS_BACKED_BY_FILE)",
                image.display(),
                mountpoint.display()
            )
        });
    }
    Ok(())
}

/// Builds the mount(2) data from the validated options, resolving `directio`
/// against the flag so an explicit `directio`/`nodirectio` in the option list
/// wins. `None` means no option data at all, which is what an EROFS mount
/// without any option expects.
fn build_options(direct_io: bool, erofs_options: &ErofsMountOptions) -> Result<Option<CString>> {
    let options = erofs_options.render(direct_io.then_some(true))?;
    if options.is_empty() {
        return Ok(None);
    }

    CString::new(options).map(Some).map_err(|_| {
        nydus_error::Error::InvalidParameter(
            "EROFS mount options contain an interior NUL byte".to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> ErofsMountOptions {
        ErofsMountOptions::parse(Some(input)).unwrap()
    }

    #[test]
    fn options_render_directio_and_admin_options() {
        assert_eq!(
            build_options(false, &ErofsMountOptions::default()).unwrap(),
            None
        );
        assert_eq!(
            build_options(true, &ErofsMountOptions::default()).unwrap(),
            Some(CString::new("directio").unwrap())
        );
        assert_eq!(
            build_options(true, &parse("inode_share,domain_id=example")).unwrap(),
            Some(CString::new("directio,inode_share,domain_id=example").unwrap())
        );
        assert_eq!(
            build_options(false, &parse("inode_share,domain_id=example")).unwrap(),
            Some(CString::new("inode_share,domain_id=example").unwrap())
        );
    }

    #[test]
    fn explicit_directio_option_wins_over_the_flag() {
        assert_eq!(
            build_options(true, &parse("nodirectio")).unwrap(),
            Some(CString::new("nodirectio").unwrap())
        );
        assert_eq!(
            build_options(false, &parse("directio")).unwrap(),
            Some(CString::new("directio").unwrap())
        );
    }

    #[test]
    fn options_reject_reserved_and_malformed_options() {
        for input in [
            "device=/tmp/x",
            "source=/tmp/x",
            "dax",
            "superblock_share",
            "fsoffset=1",
            "rw",
            "remount",
            "inode_share",
            "inode_share, domain_id=example",
            "domain_id=a,domain_id=b",
        ] {
            assert!(
                ErofsMountOptions::parse(Some(input)).is_err(),
                "options should be rejected: {input:?}"
            );
        }
    }
}
