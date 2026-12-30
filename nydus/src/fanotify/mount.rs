//! EROFS file-backed mount lifecycle.
//!
//! A supporting kernel accepts a regular bootstrap file as the mount source and
//! regular decoded blob cache files through repeated `device=<path>` options.
//! No loop, NBD, or block-device attachment is required.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nydus_error::{Context, Error, Result};

use super::core::BlobDevice;
use crate::mount::{path_cstring, ErofsMountOptions};

/// The kernel copies `mount(2)` data into a single page (`copy_mount_options`),
/// so a longer option string is silently truncated — dropping `device=` slots
/// and failing the mount with a confusing EROFS error. Reject oversized option
/// strings up front instead. 4095 assumes 4 KiB pages (one byte reserved for
/// the terminating NUL); on larger-page kernels the check is merely
/// conservative.
const MOUNT_DATA_MAX: usize = 4095;

/// Mount the file-backed EROFS bootstrap with each blob cache file as a
/// `device=` option. Validates the EROFS options, device slot order, option
/// encodability, and total option length before any syscall.
///
/// `direct_io` sets the default for the `directio` option, and
/// `erofs_options` is the validated admin-supplied option list, e.g.
/// `inode_share,domain_id=x`; an explicit `directio`/`nodirectio` there wins.
pub fn mount_erofs(
    bootstrap: &Path,
    devices: &[BlobDevice],
    mountpoint: &Path,
    direct_io: bool,
    erofs_options: &ErofsMountOptions,
) -> Result<()> {
    let source = path_cstring(bootstrap, "bootstrap")?;
    let target = path_cstring(mountpoint, "mountpoint")?;
    let fs_type = CString::new("erofs").expect("static filesystem type has no NUL");
    let options = CString::new(mount_options(devices, direct_io, erofs_options)?)
        .expect("mount option builder rejects interior NUL bytes");

    let ret = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fs_type.as_ptr(),
            libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
            options.as_ptr().cast(),
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to mount file-backed EROFS {} at {}",
                bootstrap.display(),
                mountpoint.display()
            )
        });
    }
    Ok(())
}

/// Build the binary mount data without lossy UTF-8 conversion. A comma in a
/// device path is rejected because the kernel option grammar cannot distinguish
/// it from the next mount option.
///
/// `directio` is off by default: measured on this corpus it cut cold random
/// reads by 72% and cold sequential reads by half, while saving almost
/// nothing, because the backing files' page cache is what EROFS resolves
/// metadata from and what absorbs sub-block reads. Callers may still opt in.
fn mount_options(
    devices: &[BlobDevice],
    direct_io: bool,
    erofs_options: &ErofsMountOptions,
) -> Result<Vec<u8>> {
    let mut options = b"ro".to_vec();
    let extra = erofs_options.render(direct_io.then_some(true))?;
    if !extra.is_empty() {
        options.push(b',');
        options.extend_from_slice(&extra);
    }
    let mut expected_index = 1u16;
    for device in devices {
        if device.index != expected_index {
            return Err(Error::InvalidParameter(format!(
                "device slot {} is out of order (expected {})",
                device.index, expected_index
            )));
        }
        expected_index = expected_index
            .checked_add(1)
            .ok_or_else(|| Error::Overflow("EROFS device index overflow".to_string()))?;

        let path = device.cache_path.as_os_str().as_bytes();
        if path.contains(&0) {
            return Err(Error::InvalidParameter(
                "device path contains an interior NUL byte".to_string(),
            ));
        }
        if path.contains(&b',') {
            return Err(Error::InvalidParameter(format!(
                "device path contains a comma and cannot be encoded safely: {}",
                device.cache_path.display()
            )));
        }
        options.extend_from_slice(b",device=");
        options.extend_from_slice(path);
    }
    if options.len() > MOUNT_DATA_MAX {
        return Err(Error::InvalidParameter(format!(
            "mount options for {} devices are {} bytes, over the {} B mount(2) data limit; \
             use a shorter cache directory path",
            devices.len(),
            options.len(),
            MOUNT_DATA_MAX
        )));
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::str::FromStr;

    use super::*;
    use nydus_core::BlobId;

    fn device(index: u16, path: &str) -> BlobDevice {
        BlobDevice::for_test(
            index,
            BlobId::from_str(&format!("{index:064x}")).unwrap(),
            PathBuf::from(path),
            4096,
        )
    }

    #[test]
    fn options_preserve_slot_order_and_regular_paths() {
        let devices = [
            device(1, "/cache/a.blob.data"),
            device(2, "/cache/b.blob.data"),
        ];
        assert_eq!(
            mount_options(&devices, false, &ErofsMountOptions::default()).unwrap(),
            b"ro,device=/cache/a.blob.data,device=/cache/b.blob.data"
        );
    }

    #[test]
    fn options_add_directio_and_admin_options() {
        let devices = [device(1, "/cache/a.blob.data")];
        let options = ErofsMountOptions::parse(Some("inode_share,domain_id=example")).unwrap();
        assert_eq!(
            mount_options(&devices, true, &options).unwrap(),
            b"ro,directio,inode_share,domain_id=example,device=/cache/a.blob.data"
        );
        assert_eq!(
            mount_options(&devices, false, &options).unwrap(),
            b"ro,inode_share,domain_id=example,device=/cache/a.blob.data"
        );
    }

    #[test]
    fn explicit_nodirectio_option_wins_over_the_flag() {
        let devices = [device(1, "/cache/a.blob.data")];
        let options = ErofsMountOptions::parse(Some("nodirectio")).unwrap();
        assert_eq!(
            mount_options(&devices, true, &options).unwrap(),
            b"ro,nodirectio,device=/cache/a.blob.data"
        );
    }

    #[test]
    fn options_reject_reordered_slots_and_commas() {
        let default = ErofsMountOptions::default();
        assert!(mount_options(&[device(2, "/cache/a")], false, &default).is_err());
        assert!(mount_options(&[device(1, "/cache/a,b")], false, &default).is_err());
    }

    #[test]
    fn options_reject_reserved_and_malformed_options() {
        for extra in [
            "device=/tmp/x",
            "source=/tmp/x",
            "dax",
            "superblock_share",
            "fsoffset=1",
            "rw",
            "remount",
            "inode_share",
            "inode_share, domain_id=a",
            "domain_id=a,domain_id=b",
            "domain_id=a\u{1}b",
            "inode_share,,domain_id=a",
        ] {
            let parsed = ErofsMountOptions::parse(Some(extra));
            assert!(
                parsed.is_err(),
                "options should be rejected at parse time: {extra:?}"
            );
        }
    }

    #[test]
    fn options_reject_oversized_mount_data() {
        let long_dir = format!("/cache/{}", "a".repeat(200));
        let devices: Vec<BlobDevice> = (1..=30)
            .map(|i| device(i, &format!("{long_dir}/{i}.blob.data")))
            .collect();
        let err = mount_options(&devices, false, &ErofsMountOptions::default()).unwrap_err();
        assert!(err.to_string().contains("mount(2) data limit"));
    }
}
