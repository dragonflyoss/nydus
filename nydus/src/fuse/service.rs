use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nydus_error::{Context, Error, Result};
use tracing::warn;

use super::fs::ErofsFs;
use crate::sdnotify;

/// Background FUSE workers and their mount lifecycle.
pub struct FuseService {
    // Declared before `session` so an early drop releases our duplicated
    // `/dev/fuse` descriptor before `BackgroundSession::drop` unmounts and
    // waits for the kernel connection to close.
    fuse_fd: OwnedFd,
    session: fuser::BackgroundSession,
    mountpoint: PathBuf,
}

impl FuseService {
    /// Mounts `fs` at `mountpoint` and starts serving it in the background.
    ///
    /// `mountpoint` must be absolute; relative paths are rejected before mounting.
    pub fn mount(fs: ErofsFs, mountpoint: &Path, config: &fuser::Config) -> Result<Self> {
        if !mountpoint.is_absolute() {
            return Err(Error::InvalidParameter(
                "FUSE mountpoint must be an absolute path".into(),
            ));
        }

        let session = fuser::Session::new(fs, mountpoint, config).context("mount failed")?;
        let fuse_fd = session
            .as_fd()
            .try_clone_to_owned()
            .context("failed to dup the fuse fd")?;
        let session = session.spawn().context("spawn failed")?;

        Ok(Self {
            fuse_fd,
            session,
            mountpoint: mountpoint.to_path_buf(),
        })
    }

    /// Serves until `shutdown` is set or the kernel FUSE connection ends, then
    /// unmounts and joins the background workers.
    pub fn serve(
        self,
        shutdown: &AtomicBool,
        sdnotify: Option<&sdnotify::Client>,
    ) -> std::io::Result<()> {
        let FuseService {
            fuse_fd,
            session,
            mountpoint,
        } = self;

        while !shutdown.load(Ordering::Acquire) && !connection_dead(fuse_fd.as_fd()) {
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(client) = sdnotify {
            client.notify_stopping();
        }
        drop(fuse_fd);

        finish_unmount(&mountpoint, session.umount_and_join())
    }
}

/// Treats `EBUSY` from `fuser::BackgroundSession::umount_and_join` as a clean
/// shutdown: on Linux, `fuser` detaches lazily (`MNT_DETACH`) and only returns
/// `EBUSY` after waiting for lingering client handles and detaching its session
/// thread.
fn finish_unmount(mountpoint: &Path, result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {
            warn!(
                "mount {} lazily detached while still in use; exiting",
                mountpoint.display()
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Polls only for connection failure; queued requests must not trigger teardown.
fn connection_dead(fd: BorrowedFd<'_>) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: 0,
        revents: 0,
    };
    // SAFETY: polling one fd owned by the caller for the duration of the call.
    let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
    ret > 0 && pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;

    use nydus_core::build::bootstrap::BootstrapBuilder;
    use nydus_core::build::inode::{build_tree, resolve_chunk_addrs};
    use nydus_core::ErofsReader;
    use nydus_format::erofs::EROFS_BLOCK_SIZE;

    use super::*;
    use crate::fuse::test_support::Kernel;

    struct EmptyFilesystem;

    impl fuser::Filesystem for EmptyFilesystem {}

    fn empty_erofs_fs() -> ErofsFs {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(directory.path().join("data")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes =
            build_tree(&source, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();
        let bootstrap = directory.path().join("bootstrap");
        fs::write(
            &bootstrap,
            BootstrapBuilder::new(&mut inodes).build().unwrap(),
        )
        .unwrap();
        ErofsFs::new(Arc::new(
            ErofsReader::open_metadata_only(&bootstrap).unwrap(),
        ))
        .unwrap()
    }

    fn stub_service() -> (FuseService, Kernel) {
        let (session, kernel) = Kernel::handshake(EmptyFilesystem);
        let fuse_fd = session.as_fd().try_clone_to_owned().unwrap();
        let service = FuseService {
            fuse_fd,
            session: session.spawn().unwrap(),
            mountpoint: PathBuf::from("/nonexistent-fuse-service-stub"),
        };
        (service, kernel)
    }

    #[test]
    fn mount_rejects_a_relative_mountpoint_before_mounting() {
        let err = FuseService::mount(
            empty_erofs_fs(),
            Path::new("relative/mountpoint"),
            &fuser::Config::default(),
        )
        .err()
        .unwrap();
        assert!(matches!(err, Error::InvalidParameter(_)), "{err}");
    }

    #[test]
    fn serving_observes_shutdown_without_a_signal_thread() {
        let (service, mut kernel) = stub_service();
        kernel.destroy();
        service.serve(&AtomicBool::new(true), None).unwrap();
    }

    #[test]
    fn serving_reports_stopping_when_teardown_begins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let sdnotify = sdnotify::Client::new(path, None);
        let (service, mut kernel) = stub_service();
        kernel.destroy();

        service
            .serve(&AtomicBool::new(true), Some(&sdnotify))
            .unwrap();

        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1\n");
    }

    #[test]
    fn finish_unmount_accepts_lazy_ebusy_and_propagates_other_errors() {
        let mountpoint = Path::new("/mnt/nydus");
        finish_unmount(mountpoint, Ok(())).unwrap();
        finish_unmount(
            mountpoint,
            Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
        )
        .unwrap();
        let err = finish_unmount(
            mountpoint,
            Err(std::io::Error::from_raw_os_error(libc::EIO)),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }
}
