//! Mount helpers shared by the fanotify, FUSE, and NBD mount lifecycles.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use nydus_error::{Context, Error, Result};
use tracing::{debug, info};

/// Shutdown unmount retry window: EBUSY is expected while readers still hold
/// files open, so keep trying for a bounded window (10 s) before giving up.
const UNMOUNT_RETRY_ATTEMPTS: u32 = 40;
const UNMOUNT_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Validated EROFS mount options that may be forwarded from the daemon or
/// snapshotter configuration to the kernel mount.
///
/// Only options needed for EROFS page cache sharing and explicit direct I/O
/// are accepted. Arbitrary option strings would let callers override
/// nydus-generated `device=`/`source=` options or inject incompatible options
/// such as `dax`, `superblock_share`, `fsoffset`, or duplicate `domain_id`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ErofsMountOptions {
    inode_share: bool,
    domain_id: Option<String>,
    directio: Option<bool>,
}

impl ErofsMountOptions {
    /// Parses a comma-separated option list from configuration.
    ///
    /// Supported options: `inode_share`, `domain_id=<id>`, `directio`,
    /// `nodirectio`. `inode_share` requires a non-empty `domain_id`.
    pub fn parse(input: Option<&str>) -> Result<Self> {
        let Some(input) = input else {
            return Ok(Self::default());
        };
        let mut parsed = Self::default();
        if input.trim().is_empty() {
            return Ok(parsed);
        }

        for raw in input.split(',') {
            if raw.is_empty() || raw.trim() != raw {
                return Err(Error::InvalidParameter(format!(
                    "invalid EROFS mount option {raw:?}: options must be non-empty without surrounding whitespace"
                )));
            }
            match raw {
                "inode_share" => {
                    if parsed.inode_share {
                        return Err(Error::InvalidParameter(
                            "duplicate EROFS mount option 'inode_share'".to_string(),
                        ));
                    }
                    parsed.inode_share = true;
                }
                "directio" => {
                    if parsed.directio == Some(false) {
                        return Err(Error::InvalidParameter(
                            "conflicting EROFS mount options 'directio' and 'nodirectio'"
                                .to_string(),
                        ));
                    }
                    parsed.directio = Some(true);
                }
                "nodirectio" => {
                    if parsed.directio == Some(true) {
                        return Err(Error::InvalidParameter(
                            "conflicting EROFS mount options 'directio' and 'nodirectio'"
                                .to_string(),
                        ));
                    }
                    parsed.directio = Some(false);
                }
                _ => {
                    let Some(value) = raw.strip_prefix("domain_id=") else {
                        return Err(Error::InvalidParameter(format!(
                            "unsupported or reserved EROFS mount option {raw:?}; allowed: inode_share, domain_id=<id>, directio, nodirectio"
                        )));
                    };
                    if parsed.domain_id.is_some() {
                        return Err(Error::InvalidParameter(
                            "duplicate EROFS mount option 'domain_id'".to_string(),
                        ));
                    }
                    if value.is_empty()
                        || value.len() > 255
                        || value
                            .bytes()
                            .any(|b| b == 0 || b.is_ascii_control() || b == b',')
                    {
                        return Err(Error::InvalidParameter(
                            "domain_id must be 1..=255 bytes without commas or control characters"
                                .to_string(),
                        ));
                    }
                    parsed.domain_id = Some(value.to_string());
                }
            }
        }

        if parsed.inode_share && parsed.domain_id.is_none() {
            return Err(Error::InvalidParameter(
                "EROFS mount option 'inode_share' requires 'domain_id=<id>'".to_string(),
            ));
        }
        Ok(parsed)
    }

    /// Returns whether `inode_share` was requested.
    pub fn inode_share(&self) -> bool {
        self.inode_share
    }

    /// Returns the configured sharing domain, if any.
    pub fn domain_id(&self) -> Option<&str> {
        self.domain_id.as_deref()
    }

    /// Returns the explicit direct I/O setting, if any.
    pub fn directio(&self) -> Option<bool> {
        self.directio
    }

    /// Renders the validated options for the kernel, excluding `directio`
    /// (which each mount path decides separately).
    pub fn render_non_directio(&self) -> Result<Vec<u8>> {
        let mut options = Vec::new();
        if self.inode_share {
            options.extend_from_slice(b"inode_share");
        }
        if let Some(domain_id) = &self.domain_id {
            if !options.is_empty() {
                options.push(b',');
            }
            options.extend_from_slice(b"domain_id=");
            options.extend_from_slice(domain_id.as_bytes());
        }
        Ok(options)
    }

    /// Renders all validated options, resolving `directio` against `default`.
    pub fn render(&self, default_directio: Option<bool>) -> Result<Vec<u8>> {
        let mut options = Vec::new();
        match self.directio.or(default_directio) {
            Some(true) => options.extend_from_slice(b"directio"),
            Some(false) => options.extend_from_slice(b"nodirectio"),
            None => {}
        }
        let rest = self.render_non_directio()?;
        if !rest.is_empty() {
            if !options.is_empty() {
                options.push(b',');
            }
            options.extend_from_slice(&rest);
        }
        Ok(options)
    }
}

/// NUL-check a path before handing it to a `mount(2)`-family syscall.
pub fn path_cstring(path: &Path, kind: &str) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|err| {
        Error::InvalidParameter(format!("{kind} path contains an interior NUL byte: {err}"))
    })
}

/// Unmount whatever is mounted at `mountpoint`: a plain `umount2(., 0)`
/// without any retry — [`unmount`] owns the EBUSY retry policy.
pub fn umount2(mountpoint: &Path) -> Result<()> {
    let target = path_cstring(mountpoint, "mountpoint")?;
    let ret = unsafe { libc::umount2(target.as_ptr(), 0) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to unmount: {}", mountpoint.display()));
    }
    Ok(())
}

/// True when an unmount error means "nothing is mounted there" (EINVAL: not a
/// mount point; ENOENT: the path is gone), so unmounting is a no-op success.
fn is_not_mounted(err: &Error) -> bool {
    matches!(
        err.io_error().and_then(|io| io.raw_os_error()),
        Some(libc::EINVAL) | Some(libc::ENOENT)
    )
}

/// True when an unmount error means the mount is still in use (EBUSY): the
/// only transient failure, so the only one worth another attempt.
fn is_busy(err: &Error) -> bool {
    matches!(
        err.io_error().and_then(|io| io.raw_os_error()),
        Some(libc::EBUSY)
    )
}

/// Unmount `mountpoint` during a daemon shutdown. EBUSY (readers still hold
/// files open) is retried for a bounded window; any other error fails fast.
/// `on_retry` runs after a failed attempt, before the next one (e.g. fanotify
/// deny-drains newly queued events). Returns the final error when unmounting
/// gives up, so each daemon logs its own consequences.
pub fn unmount(mountpoint: &Path, mut on_retry: impl FnMut()) -> Result<()> {
    for attempt in 1..=UNMOUNT_RETRY_ATTEMPTS {
        match umount2(mountpoint) {
            Ok(()) => {
                info!("unmounted {}", mountpoint.display());
                return Ok(());
            }
            // Nothing mounted (e.g. the signal arrived before the mount
            // happened): retrying would only stall the shutdown for the
            // whole retry window.
            Err(err) if is_not_mounted(&err) => {
                debug!(
                    "nothing mounted at {}: {}",
                    mountpoint.display(),
                    err.report()
                );
                return Ok(());
            }
            Err(err) if is_busy(&err) && attempt < UNMOUNT_RETRY_ATTEMPTS => {
                debug!(
                    "unmount attempt {attempt} failed: {} (retrying)",
                    err.report()
                );
                on_retry();
                std::thread::sleep(UNMOUNT_RETRY_DELAY);
            }
            Err(err) => {
                return Err(err.context(format!(
                    "gave up at unmount attempt {attempt}/{UNMOUNT_RETRY_ATTEMPTS}"
                )))
            }
        }
    }
    unreachable!("the final unmount attempt always returns")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders_sharing_options() {
        let options = ErofsMountOptions::parse(Some("inode_share,domain_id=tenant-a")).unwrap();
        assert!(options.inode_share());
        assert_eq!(options.domain_id(), Some("tenant-a"));
        assert_eq!(
            options.render_non_directio().unwrap(),
            b"inode_share,domain_id=tenant-a"
        );
        assert_eq!(
            options.render(None).unwrap(),
            b"inode_share,domain_id=tenant-a"
        );
        assert_eq!(
            options.render(Some(true)).unwrap(),
            b"directio,inode_share,domain_id=tenant-a"
        );
    }

    #[test]
    fn directio_overrides_mount_default() {
        let options = ErofsMountOptions::parse(Some("nodirectio")).unwrap();
        assert_eq!(options.render(Some(true)).unwrap(), b"nodirectio");
        let options = ErofsMountOptions::parse(Some("directio")).unwrap();
        assert_eq!(options.render(Some(false)).unwrap(), b"directio");
    }

    #[test]
    fn rejects_reserved_injected_and_malformed_options() {
        for input in [
            "device=/tmp/x",
            "source=/tmp/x",
            "dax",
            "superblock_share",
            "fsoffset=1",
            "ro",
            "rw",
            "remount",
            "domain_id=a,domain_id=b",
            "inode_share,inode_share,domain_id=a",
            "directio,nodirectio",
            "inode_share",
            "domain_id=",
            "domain_id=a,b",
            "inode_share, domain_id=a",
            "domain_id=a\0b",
            "unknown=1",
            "inode_share,,domain_id=a",
        ] {
            assert!(
                ErofsMountOptions::parse(Some(input)).is_err(),
                "input should be rejected: {input:?}"
            );
        }
    }
}
