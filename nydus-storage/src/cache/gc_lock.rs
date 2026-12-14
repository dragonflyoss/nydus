//! Cache GC locks: a process holds a shared lock on every cached blob of an
//! image it has open, and cache GC evicts a blob only under an exclusive lock.
//!
//! ```text
//! lock file: /var/lib/nydus-snapshotter/cache/9f8e....gc.lock (mode 0600)
//!
//! daemon / preheat  ──▶ flock(LOCK_SH)           (blocks GC eviction, refreshes mtime)
//! cache GC          ──▶ flock(LOCK_EX | LOCK_NB) (evicts only when no process holds LOCK_SH)
//! ```

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tracing::debug;

/// The file name suffix of a blob's cache GC lock.
const GC_LOCK_SUFFIX: &str = ".gc.lock";

/// The shared lock a process holds on a blob's cache files while it has the
/// image open, so cache GC never evicts a blob in use.
#[derive(Debug)]
pub(crate) struct GcLock {
    /// The path of the lock file.
    path: PathBuf,

    /// The locked file descriptor, refreshed and unlocked when dropped.
    file: File,
}

/// Implements the blob cache GC lock.
impl GcLock {
    /// Acquires a shared lock on `<cache_dir>/<blob_id>.gc.lock`, creating the
    /// file when absent and refreshing its modification time (following
    /// systemd's `lock-util.c` reopen-on-unlink loop).
    ///
    /// ```text
    /// open(O_CREAT | O_NOFOLLOW) ──▶ flock(LOCK_SH) ──▶ dev/ino matches path?
    ///   ▲                                                  ├─ yes ──▶ refresh mtime ──▶ Ok(GcLock)
    ///   └───────────────── unlinked / replaced ────────────┘
    /// ```
    pub(crate) fn acquire(cache_dir: &Path, blob_id: &str) -> io::Result<Self> {
        let path = cache_dir.join(format!("{blob_id}{GC_LOCK_SUFFIX}"));
        loop {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;

            if let Some(lock) = Self::try_lock_file(&path, file)? {
                return Ok(lock);
            }
        }
    }

    /// Acquires a shared flock on `file` and verifies it is still the inode
    /// linked at `path`, returning `Ok(None)` when a concurrent GC eviction
    /// unlinked it before the lock was granted.
    fn try_lock_file(path: &Path, file: File) -> io::Result<Option<Self>> {
        // Block until any concurrent GC eviction finishes unlinking.
        loop {
            // SAFETY: `file` is an open file descriptor owned by this scope.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) } == 0 {
                break;
            }

            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }

        let locked_metadata = file.metadata()?;
        match fs::symlink_metadata(path) {
            Ok(path_metadata)
                if locked_metadata.dev() == path_metadata.dev()
                    && locked_metadata.ino() == path_metadata.ino() =>
            {
                let lock = Self {
                    path: path.to_path_buf(),
                    file,
                };
                lock.refresh();
                Ok(Some(lock))
            }
            Ok(_) => Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Refreshes the modification time of the locked file to record recent use.
    /// A failure only leaves the blob looking older to cache GC, so it is
    /// logged and not returned.
    pub(crate) fn refresh(&self) {
        if let Err(err) = self.file.set_modified(SystemTime::now()) {
            debug!("refresh gc lock {}: {err}", self.path.display());
        }
    }
}

/// Implements releasing the shared lock and recording the blob's last-used time.
impl Drop for GcLock {
    /// Refreshes the lock file modification time before releasing the descriptor.
    fn drop(&mut self) {
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;
    use tempfile::tempdir;

    fn try_exclusive_lock(path: &Path) -> bool {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    #[test]
    fn acquire_holds_shared_lock_blocking_exclusive_flock() {
        let dir = tempdir().unwrap();
        let blob_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let path = dir.path().join(format!("{blob_id}{GC_LOCK_SUFFIX}"));

        let first = GcLock::acquire(dir.path(), blob_id).unwrap();
        let second = GcLock::acquire(dir.path(), blob_id).unwrap();
        assert!(!try_exclusive_lock(&path));

        drop(first);
        assert!(!try_exclusive_lock(&path));

        drop(second);
        assert!(try_exclusive_lock(&path));
    }

    #[test]
    fn acquire_reopens_lock_file_unlinked_under_waiter() {
        let dir = tempdir().unwrap();
        let blob_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let path = dir.path().join(format!("{blob_id}{GC_LOCK_SUFFIX}"));

        fs::write(&path, b"old").unwrap();
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        let stale = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        fs::remove_file(&path).unwrap();

        let waiter_path = path.clone();
        let waiter = thread::spawn(move || GcLock::try_lock_file(&waiter_path, stale).unwrap());
        drop(holder);
        assert!(waiter.join().unwrap().is_none());

        let lock = GcLock::acquire(dir.path(), blob_id).unwrap();
        assert!(fs::read(&path).unwrap().is_empty());
        assert_eq!(
            lock.file.metadata().unwrap().ino(),
            fs::symlink_metadata(&path).unwrap().ino()
        );
        assert!(!try_exclusive_lock(&path));
    }

    #[test]
    fn acquire_and_drop_refresh_lock_file_mtime() {
        let dir = tempdir().unwrap();
        let blob_id = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let path = dir.path().join(format!("{blob_id}{GC_LOCK_SUFFIX}"));

        let past = SystemTime::now() - Duration::from_secs(3600);
        File::create(&path).unwrap().set_modified(past).unwrap();

        let lock = GcLock::acquire(dir.path(), blob_id).unwrap();
        let after_acquire = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(after_acquire > past);

        lock.file.set_modified(past).unwrap();
        drop(lock);
        let after_drop = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(after_drop > past);
    }
}
