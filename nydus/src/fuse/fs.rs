use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, InitFlags, IoctlFlags, KernelConfig, LockOwner, OpenFlags, PollEvents, PollFlags,
    PollNotifier, ReplyAttr, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyIoctl, ReplyLseek, ReplyOpen, ReplyPoll, ReplyStatfs, ReplyStatx, ReplyXattr, Request,
    StatxMask,
};

use nydus_format::erofs::{
    ErofsInode, XattrEntry, EROFS_FT_BLKDEV, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_FIFO,
    EROFS_FT_REG_FILE, EROFS_FT_SOCK, EROFS_FT_SYMLINK, EROFS_INODE_COMPRESSED_FULL,
    EROFS_UUID_SIZE,
};
use nydus_telemetry::metrics;

use nydus_core::ErofsReader;

const FUSE_ROOT_ID: u64 = 1;

/// Synthetic FUSE inode number for `nid == 0` when `root_nid != 0`, avoiding
/// collision with `FUSE_ROOT_ID` while keeping `nid + 1` for all other nids.
const NID_ZERO_INO: u64 = u64::MAX;

const EROFS_FUSE_TIMEOUT: Duration = Duration::from_secs(86400 * 365 * 10);

/// Longest name EROFS can encode, reported through statfs and enforced in
/// lookup. The kernel only rejects names above FUSE_NAME_MAX (1024), so a
/// filesystem that advertises a smaller f_namelen has to check it itself or
/// callers get ENOENT where POSIX requires ENAMETOOLONG.
const EROFS_NAME_MAX: usize = 255;

pub struct ErofsFs {
    reader: Arc<ErofsReader>,
    /// The image's metrics, every operation recorded into its `fs` group.
    metrics: Arc<metrics::Metrics>,
    /// Workers retain ownership even if fuser detaches them during failed teardown.
    pub(super) owner: Arc<Mutex<Option<super::upgrade::SessionOwner>>>,
    /// Kernel accepts ENOSYS from open/opendir as "stop sending them": file
    /// and directory opens then cost no FUSE round-trip at all and the dummy
    /// handles keep the page cache (KEEP_CACHE, and CACHE_DIR for dirs).
    no_open: AtomicBool,
    no_opendir: AtomicBool,
    no_xattr: bool,
    inode_generation: Generation,
    total_blocks: u64,
}

impl ErofsFs {
    pub fn new(reader: Arc<ErofsReader>) -> io::Result<Self> {
        let sb = reader.superblock();
        let root_nid = sb.root_nid();
        let inode_generation = Generation(u64::from(derive_inode_generation(&sb.uuid)));
        let total_blocks = reader
            .blob_infos()?
            .iter()
            .fold(sb.blocks(), |acc, info| acc.saturating_add(info.blocks));

        let root = reader.inode(root_nid)?;
        let no_xattr = reader
            .read_xattrs(root_nid, &root)?
            .iter()
            .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1");

        Ok(Self {
            metrics: reader.metrics().clone(),
            reader,
            owner: Arc::new(Mutex::new(None)),
            no_open: AtomicBool::new(false),
            no_opendir: AtomicBool::new(false),
            no_xattr,
            inode_generation,
            total_blocks,
        })
    }

    /// Restores INIT-derived opt-outs for an adopted session, which never sees INIT.
    pub(super) fn restore_init_flags(&self, negotiated: InitFlags) {
        self.no_open.store(
            negotiated.contains(InitFlags::FUSE_NO_OPEN_SUPPORT),
            Ordering::Relaxed,
        );
        self.no_opendir.store(
            negotiated.contains(InitFlags::FUSE_NO_OPENDIR_SUPPORT),
            Ordering::Relaxed,
        );
    }

    /// Returns the FUSE entry generation for `ino`.
    ///
    /// Linux's `fuse_lookup_name()` requires `FUSE_ROOT_ID` to carry
    /// generation 0.
    fn entry_generation(&self, ino: u64) -> Generation {
        if ino == FUSE_ROOT_ID {
            Generation(0)
        } else {
            self.inode_generation
        }
    }

    fn ino_to_nid(&self, ino: u64) -> u64 {
        let root_nid = self.reader.superblock().root_nid();
        if ino == FUSE_ROOT_ID {
            root_nid
        } else if ino == NID_ZERO_INO && root_nid != 0 {
            0
        } else {
            ino.saturating_sub(FUSE_ROOT_ID)
        }
    }

    fn nid_to_ino(&self, nid: u64) -> u64 {
        let root_nid = self.reader.superblock().root_nid();
        if nid == root_nid {
            FUSE_ROOT_ID
        } else if nid == 0 {
            NID_ZERO_INO
        } else {
            // A nid no inode can have, from a damaged dirent, must not wrap.
            nid.saturating_add(FUSE_ROOT_ID)
        }
    }

    fn make_attr(&self, nid: u64, inode: &ErofsInode<'_>) -> FileAttr {
        let ino = self.nid_to_ino(nid);
        let sb = self.reader.superblock();
        let block_size = 1u64 << sb.blkszbits;
        let mtime_secs = inode.mtime(sb.epoch());
        let mtime_nsec = inode.mtime_nsec(sb.fixed_nsec());
        let size = inode.size();
        let mode = inode.mode() as u32;
        let kind = mode_to_kind(mode);
        // Multiply last so that no `i_size` overflows. For z_erofs compressed
        // regular files, match the kernel EROFS driver (`fs/erofs/inode.c`)
        // which reports compressed block count (`i_u`) scaled to 512B sectors.
        let data_blocks = if inode.data_layout() == EROFS_INODE_COMPRESSED_FULL
            && (mode & libc::S_IFMT) == libc::S_IFREG
        {
            u64::from(inode.i_u())
        } else {
            size.div_ceil(block_size)
        };
        let blocks = data_blocks * (block_size / 512);
        let time = erofs_time(mtime_secs, mtime_nsec);
        let rdev =
            if (mode & libc::S_IFMT) == libc::S_IFCHR || (mode & libc::S_IFMT) == libc::S_IFBLK {
                inode.rdev()
            } else {
                0
            };

        // The root directory is created by whichever tool staged the layer, so
        // its permission bits are really that tool's umask. A umask of 0077
        // yields 0700 and locks every other uid out of the container rootfs,
        // and `rootmode=` does not override them. nydus v2 pins the root to
        // 0755 at runtime for the same reason.
        let perm = if ino == FUSE_ROOT_ID {
            (mode & !0o777) | 0o755
        } else {
            mode
        } & 0o7777;

        FileAttr {
            ino: INodeNo(ino),
            size,
            blocks,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: time,
            kind,
            perm: perm as u16,
            nlink: inode.nlink(),
            uid: inode.uid(),
            gid: inode.gid(),
            rdev,
            blksize: block_size as u32,
            flags: 0,
        }
    }

    /// Returns the nid `name` resolves to under `parent_nid`.
    ///
    /// Resolves `"."` and `"/"` to `parent_nid` regardless of inode type:
    /// `"."` is used by `FUSE_EXPORT_SUPPORT`, and `"/"` is sent by
    /// `fuse_dentry_revalidate()` on a disconnected anonymous dentry
    /// (`d_obtain_alias`, `d_parent == d`, `d_name == "/"`) after overlayfs
    /// decodes a lower FUSE origin handle following cache eviction. VFS path
    /// splitting never passes `'/'` in a regular component, so `b"/"`
    /// uniquely identifies disconnected-dentry self-revalidation.
    fn lookup_nid(&self, parent_nid: u64, name: &[u8]) -> io::Result<Option<u64>> {
        if name == b"." || name == b"/" {
            return Ok(Some(parent_nid));
        }
        let parent = self.reader.inode(parent_nid)?;
        if (parent.mode() as u32 & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        self.reader.lookup_dir_entry(parent_nid, &parent, name)
    }

    /// Iterate a readdir(plus) page straight from the mapped directory blocks.
    /// Cookies are directory byte offsets, valid for every handle and across
    /// process replacement. The callback receives the next cookie; returning
    /// `false` stops iteration, so callers only save cookies for accepted entries.
    fn for_each_dir_entry<F>(&self, ino: INodeNo, offset: u64, cb: F) -> io::Result<()>
    where
        F: FnMut(u64, u8, &[u8], u64) -> io::Result<bool>,
    {
        let nid = self.ino_to_nid(ino.0);
        let vi = self.reader.inode(nid)?;
        self.reader.for_each_dir_entry_from(nid, &vi, offset, cb)
    }

    fn should_hide_xattr(ino: u64, entry: &XattrEntry) -> bool {
        (ino == FUSE_ROOT_ID && entry.is_nydus()) || entry.is_nydus_merge()
    }
}

fn io_errno(e: &io::Error) -> Errno {
    Errno::from_i32(e.raw_os_error().unwrap_or(libc::EIO))
}

/// EROFS stores seconds as u64 but the kernel reads them as signed, so a
/// layer time before the epoch is valid.
fn erofs_time(secs: u64, nsec: u32) -> SystemTime {
    let secs = secs as i64;
    let whole = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    whole
        .and_then(|time| time.checked_add(Duration::from_nanos(nsec.into())))
        .unwrap_or(UNIX_EPOCH)
}

/// The reply body for a cached negative lookup: ino 0 tells the kernel "no
/// such entry, remember that for the ttl". Every other field is ignored.
fn negative_attr() -> FileAttr {
    FileAttr {
        ino: INodeNo(0),
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: FileType::RegularFile,
        perm: 0,
        nlink: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 0,
        flags: 0,
    }
}

/// RAII guard that records a FUSE operation's outcome and latency into the
/// image's metrics on drop. It assumes success unless
/// [`fail`](FsOpMetric::fail) is called before the op replies with an error.
struct FsOpMetric<'a> {
    metrics: &'a metrics::FsMetrics,
    op: metrics::FsOp,
    start: Instant,
    errored: bool,
}

impl<'a> FsOpMetric<'a> {
    fn new(metrics: &'a metrics::FsMetrics, op: metrics::FsOp) -> Self {
        Self {
            metrics,
            op,
            start: Instant::now(),
            errored: false,
        }
    }

    fn fail(&mut self) {
        self.errored = true;
    }
}

impl Drop for FsOpMetric<'_> {
    fn drop(&mut self) {
        if self.errored {
            self.metrics.collect_op_failure_metrics(self.op);
        } else {
            self.metrics
                .collect_op_finished_metrics(self.op, self.start.elapsed());
        }
    }
}

fn mode_to_kind(mode: u32) -> FileType {
    match mode & libc::S_IFMT {
        libc::S_IFREG => FileType::RegularFile,
        libc::S_IFDIR => FileType::Directory,
        libc::S_IFLNK => FileType::Symlink,
        libc::S_IFBLK => FileType::BlockDevice,
        libc::S_IFCHR => FileType::CharDevice,
        libc::S_IFIFO => FileType::NamedPipe,
        libc::S_IFSOCK => FileType::Socket,
        _ => FileType::RegularFile,
    }
}

fn erofs_ft_to_kind(ft: u8) -> FileType {
    match ft {
        EROFS_FT_REG_FILE => FileType::RegularFile,
        EROFS_FT_DIR => FileType::Directory,
        EROFS_FT_CHRDEV => FileType::CharDevice,
        EROFS_FT_BLKDEV => FileType::BlockDevice,
        EROFS_FT_FIFO => FileType::NamedPipe,
        EROFS_FT_SOCK => FileType::Socket,
        EROFS_FT_SYMLINK => FileType::Symlink,
        _ => FileType::RegularFile,
    }
}

/// Derives a deterministic 32-bit FUSE inode generation from the EROFS
/// superblock UUID.
///
/// An all-zero legacy UUID maps to 0. Any non-zero UUID maps to a non-zero
/// `u32` so it survives Linux VFS truncation into `inode->i_generation`.
fn derive_inode_generation(uuid: &[u8; EROFS_UUID_SIZE]) -> u32 {
    if *uuid == [0u8; EROFS_UUID_SIZE] {
        return 0;
    }

    let folded = uuid.chunks_exact(4).fold(0u32, |acc, chunk| {
        acc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
    });
    if folded == 0 {
        1
    } else {
        folded
    }
}

impl Filesystem for ErofsFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // fuser only requests ASYNC_READ|BIG_WRITES|MAX_PAGES by default, so
        // without these the kernel never issues READDIRPLUS (leaving our
        // readdirplus implementation dead code), serializes lookups within one
        // directory, and drops cached symlink targets.
        let _ = config.add_capabilities(InitFlags::FUSE_DO_READDIRPLUS);
        // Deliberately NOT FUSE_READDIRPLUS_AUTO: under AUTO the kernel's
        // heuristic falls back to plain READDIR for large directories, and a
        // following stat of every entry becomes one LOOKUP round trip each.
        let _ = config.add_capabilities(InitFlags::FUSE_PARALLEL_DIROPS);
        let _ = config.add_capabilities(InitFlags::FUSE_CACHE_SYMLINKS);
        // Let the kernel resolve the file handle of an inode it evicted, by
        // looking up "." on it.
        let _ = config.add_capabilities(InitFlags::FUSE_EXPORT_SUPPORT);
        // Allow idmapped mounts (mount_setattr MOUNT_ATTR_IDMAP) on this
        // read-only DefaultPermissions + allow_other filesystem.
        let _ = config.add_capabilities(InitFlags::FUSE_ALLOW_IDMAP);
        // Let the kernel enforce POSIX ACL xattrs served by getxattr when
        // xattrs are enabled.
        if !self.no_xattr {
            let _ = config.add_capabilities(InitFlags::FUSE_POSIX_ACL);
        }
        if config
            .add_capabilities(InitFlags::FUSE_NO_OPEN_SUPPORT)
            .is_ok()
        {
            self.no_open.store(true, Ordering::Relaxed);
        }
        if config
            .add_capabilities(InitFlags::FUSE_NO_OPENDIR_SUPPORT)
            .is_ok()
        {
            self.no_opendir.store(true, Ordering::Relaxed);
        }
        // Default of 16 throttles the kernel's async readahead pipeline.
        let _ = config.set_max_background(64);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Lookup);
        let target = name.as_bytes();
        if target.len() > EROFS_NAME_MAX {
            m.fail();
            reply.error(Errno::ENAMETOOLONG);
            return;
        }
        let parent_nid = self.ino_to_nid(parent.0);
        let found = match self.lookup_nid(parent_nid, target) {
            Ok(found) => found,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };

        if let Some(child_nid) = found {
            match self.reader.inode(child_nid) {
                Ok(child_inode) => {
                    let attr = self.make_attr(child_nid, &child_inode);
                    reply.entry(
                        &EROFS_FUSE_TIMEOUT,
                        &attr,
                        self.entry_generation(attr.ino.0),
                    );
                }
                Err(err) => {
                    m.fail();
                    reply.error(io_errno(&err));
                }
            }
            return;
        }

        // Cache the miss: an entry with ino 0 is a negative dentry the kernel
        // keeps for the ttl, so repeats resolve in the dcache instead of one
        // FUSE round trip each. The image is immutable, so a miss holds
        // forever — and module resolution (Node's require walk, Python's
        // sys.path probing) retries the same missing names constantly. A
        // miss is an answer and not a failed operation.
        reply.entry(&EROFS_FUSE_TIMEOUT, &negative_attr(), Generation(0));
    }

    fn forget(&self, _req: &Request, _ino: INodeNo, _nlookup: u64) {
        let _m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Forget);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Getattr);
        let nid = self.ino_to_nid(ino.0);
        match self.reader.inode(nid) {
            Ok(vi) => {
                let attr = self.make_attr(nid, &vi);
                reply.attr(&EROFS_FUSE_TIMEOUT, &attr);
            }
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
            }
        }
    }

    fn statx(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: Option<FileHandle>,
        _flags: u32,
        _mask: StatxMask,
        reply: ReplyStatx,
    ) {
        // ENOSYS makes the kernel set fc->no_statx = 1 and serve statx(2) out
        // of getattr without fuser's default "[Not Implemented]" warning on
        // Linux 6.13+.
        reply.error(Errno::ENOSYS);
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Open);
        // ENOSYS makes the kernel treat this and every later open as success
        // without a handle, with KEEP_CACHE semantics; the read-only mount
        // already rejects write opens before they reach us.
        if self.no_open.load(Ordering::Relaxed) {
            reply.error(Errno::ENOSYS);
            return;
        }
        if flags.0 & (libc::O_WRONLY | libc::O_RDWR) != 0 {
            m.fail();
            reply.error(Errno::EROFS);
            return;
        }

        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };
        if (vi.mode() as u32 & libc::S_IFMT) != libc::S_IFREG {
            m.fail();
            reply.error(Errno::EISDIR);
            return;
        }

        reply.opened(FileHandle(nid), FopenFlags::FOPEN_KEEP_CACHE);
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let _m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Release);
        reply.ok();
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        // Read-only filesystem: there is no dirty state or lock bookkeeping to
        // flush. Implement this explicitly to avoid the fuser default ENOSYS
        // warning on every close() of duplicated file descriptors.
        reply.ok();
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // Read-only filesystem: ENOSYS makes the kernel set fc->no_fsync = 1
        // and return success to callers without fuser's default warning.
        reply.error(Errno::ENOSYS);
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Read);
        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };

        // Reuse a per-worker buffer: a fresh Vec per request costs an mmap
        // round-trip plus page faults for every large read.
        thread_local! {
            static READ_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        READ_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            buf.reserve(size as usize);
            match self
                .reader
                .write_file_data_to(nid, &vi, offset, size, &mut *buf)
            {
                Ok(_) => reply.data(&buf),
                Err(err) => {
                    tracing::warn!(nid, offset, size, "read failed: {err}");
                    m.fail();
                    reply.error(io_errno(&err));
                }
            }
        });
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Readlink);
        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };
        match self.reader.read_symlink(nid, &vi) {
            Ok(data) => reply.data(&data),
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
            }
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Opendir);
        // See open(): dropping opendir/releasedir round-trips also gives the
        // kernel-side dummy handle FOPEN_CACHE_DIR, so repeat listings are
        // served from the page cache without any FUSE traffic.
        if self.no_opendir.load(Ordering::Relaxed) {
            reply.error(Errno::ENOSYS);
            return;
        }
        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };
        if (vi.mode() as u32 & libc::S_IFMT) != libc::S_IFDIR {
            m.fail();
            reply.error(Errno::ENOTDIR);
            return;
        }

        // Handles carry no state: readdir cookies are directory byte offsets.
        reply.opened(
            FileHandle(0),
            FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_CACHE_DIR,
        );
    }

    /// Byte-offset cookies are process-independent, so a successor can resume a
    /// handle without observing its opendir.
    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Readdir);
        let result =
            self.for_each_dir_entry(ino, offset, |entry_nid, file_type, name, next_offset| {
                let ino = self.nid_to_ino(entry_nid);
                let kind = erofs_ft_to_kind(file_type);
                Ok(!reply.add(INodeNo(ino), next_offset, kind, OsStr::from_bytes(name)))
            });
        if let Err(err) = result {
            m.fail();
            reply.error(io_errno(&err));
            return;
        }
        reply.ok();
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Readdirplus);
        let result =
            self.for_each_dir_entry(ino, offset, |entry_nid, _file_type, name, next_offset| {
                let child_inode = self.reader.inode(entry_nid)?;
                let attr = self.make_attr(entry_nid, &child_inode);
                let ino = self.nid_to_ino(entry_nid);
                Ok(!reply.add(
                    INodeNo(ino),
                    next_offset,
                    OsStr::from_bytes(name),
                    &EROFS_FUSE_TIMEOUT,
                    &attr,
                    self.entry_generation(ino),
                ))
            });
        if let Err(err) = result {
            m.fail();
            reply.error(io_errno(&err));
            return;
        }
        reply.ok();
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // Read-only filesystem: ENOSYS makes the kernel set fc->no_fsyncdir = 1
        // and return success to callers without fuser's default warning.
        reply.error(Errno::ENOSYS);
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let _m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Statfs);
        let sb = self.reader.superblock();
        let block_size = 1u64 << sb.blkszbits;
        reply.statfs(
            self.total_blocks,
            0,
            0,
            sb.inos(),
            0,
            block_size as u32,
            EROFS_NAME_MAX as u32,
            block_size as u32,
        );
    }

    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        let _m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Access);
        reply.ok();
    }

    fn poll(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _ph: PollNotifier,
        _events: PollEvents,
        _flags: PollFlags,
        reply: ReplyPoll,
    ) {
        // Let the kernel cache unsupported polling and use DEFAULT_POLLMASK.
        // Forwarding every poll can block a reader's network event loop behind
        // reads that occupy all FUSE workers and need that loop to make progress.
        reply.error(Errno::ENOSYS);
    }

    fn ioctl(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: IoctlFlags,
        _cmd: u32,
        _in_data: &[u8],
        _out_size: u32,
        reply: ReplyIoctl,
    ) {
        // Read-only EROFS images expose no ioctls (e.g. FS_IOC_GETFLAGS from
        // OverlayFS copy-up). Reply ENOTTY explicitly to avoid fuser's default
        // "[Not Implemented]" warning on every copy-up.
        reply.error(Errno::ENOTTY);
    }

    fn lseek(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: i64,
        _whence: i32,
        reply: ReplyLseek,
    ) {
        // ENOSYS makes the kernel set fc->no_lseek = 1 and fall back to
        // generic_file_llseek without fuser's default "[Not Implemented]"
        // warning on the first SEEK_DATA/SEEK_HOLE probe.
        reply.error(Errno::ENOSYS);
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Getxattr);
        if self.no_xattr {
            reply.error(Errno::ENOSYS);
            return;
        }
        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };
        let xattrs = match self.reader.read_xattrs(nid, &vi) {
            Ok(x) => x,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };
        let found = xattrs.iter().find(|entry| {
            entry.name() == name.as_bytes() && !Self::should_hide_xattr(ino.0, entry)
        });
        if let Some(entry) = found {
            if size == 0 {
                reply.size(entry.value.len() as u32);
                return;
            }
            if (size as usize) < entry.value.len() {
                m.fail();
                reply.error(Errno::ERANGE);
                return;
            }
            reply.data(&entry.value);
            return;
        }

        // A missing attribute is an answer and not a failed operation.
        reply.error(Errno::ENODATA);
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let mut m = FsOpMetric::new(&self.metrics.fs, metrics::FsOp::Listxattr);

        if self.no_xattr {
            // Return an empty xattr list rather than ENOSYS/EOPNOTSUPP so
            // tools (`tar --xattrs`, `rsync -X`, `getfattr`) and OverlayFS
            // lower-only paths match kernel EROFS semantics, while `getxattr`
            // keeps the zero-round-trip ENOSYS fast path on hot paths.
            if size == 0 {
                reply.size(0);
            } else {
                reply.data(&[]);
            }
            return;
        }

        let nid = self.ino_to_nid(ino.0);
        let vi = match self.reader.inode(nid) {
            Ok(vi) => vi,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };

        let xattrs = match self.reader.read_xattrs(nid, &vi) {
            Ok(x) => x,
            Err(err) => {
                m.fail();
                reply.error(io_errno(&err));
                return;
            }
        };

        // Build null-separated list of xattr names
        let mut names_buf: Vec<u8> = Vec::new();
        for entry in &xattrs {
            if Self::should_hide_xattr(ino.0, entry) {
                continue;
            }
            names_buf.extend_from_slice(&entry.name());
            names_buf.push(0);
        }

        if size == 0 {
            reply.size(names_buf.len() as u32);
            return;
        }
        if (size as usize) < names_buf.len() {
            m.fail();
            reply.error(Errno::ERANGE);
            return;
        }
        reply.data(&names_buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuse::test_support::{Kernel, Opcode};
    use nydus_core::build::bootstrap::BootstrapBuilder;
    use nydus_core::build::inode::InodeData;
    use nydus_core::build::inode::{build_tree, resolve_chunk_addrs};
    use nydus_format::erofs::{
        XattrEntry, EROFS_BLOCK_SIZE, EROFS_DIRENT_SIZE, EROFS_INODE_FLAT_INLINE,
        EROFS_INODE_FLAT_PLAIN, NYDUS_XATTR_NO_XATTR,
    };
    use nydus_format::utils::bytes::{read_u32_at, read_u64_at};
    use std::collections::HashSet;
    use std::fs;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::net::UnixListener;

    #[test]
    fn erofs_times_before_the_epoch_are_signed() {
        assert_eq!(erofs_time(5, 7), UNIX_EPOCH + Duration::new(5, 7));
        assert_eq!(
            erofs_time(-1i64 as u64, 0),
            UNIX_EPOCH - Duration::from_secs(1)
        );
        assert_eq!(
            erofs_time(-2i64 as u64, 500_000_000),
            UNIX_EPOCH - Duration::from_millis(1500)
        );
        assert_eq!(
            erofs_time(i64::MIN as u64, 0),
            UNIX_EPOCH - Duration::from_secs(i64::MIN.unsigned_abs())
        );
    }

    #[test]
    fn no_xattr_is_derived_from_root_marker() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("child"), b"").unwrap();
        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(directory.path().join("data")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes =
            build_tree(&source, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();
        let bootstrap = directory.path().join("bootstrap");

        for (root_xattr, expected) in [
            (XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b"1"), true),
            (XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b"0"), false),
            (XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b""), false),
            (
                XattrEntry::new(b"user.nydus.no_xattr", b"1".to_vec()).unwrap(),
                false,
            ),
            (XattrEntry::new_nydus(b"other", b"1"), false),
        ] {
            inodes[0].xattrs = vec![root_xattr];
            inodes[1].xattrs = vec![XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b"1")];
            let bytes = BootstrapBuilder::new(&mut inodes).build().unwrap();
            fs::write(&bootstrap, bytes).unwrap();
            let reader = ErofsReader::open_metadata_only(&bootstrap).unwrap();
            let filesystem = ErofsFs::new(Arc::new(reader)).unwrap();
            assert_eq!(filesystem.no_xattr, expected);
        }
        let marker = XattrEntry::new_nydus(NYDUS_XATTR_NO_XATTR, b"1");
        assert!(ErofsFs::should_hide_xattr(FUSE_ROOT_ID, &marker));
        assert!(!ErofsFs::should_hide_xattr(FUSE_ROOT_ID + 1, &marker));

        let merge_hint =
            XattrEntry::new_nydus(nydus_format::erofs::NYDUS_XATTR_MERGE_DIR_IMPLICIT, b"1");
        assert!(ErofsFs::should_hide_xattr(FUSE_ROOT_ID, &merge_hint));
        assert!(ErofsFs::should_hide_xattr(FUSE_ROOT_ID + 1, &merge_hint));
    }

    #[test]
    fn total_blocks_and_nid_zero_mapping_handle_device_slots() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("child"), b"").unwrap();
        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(directory.path().join("data")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes =
            build_tree(&source, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();

        let bootstrap = directory.path().join("bootstrap");
        let slot = nydus_format::erofs::ErofsDeviceSlot::with_blob_id(123, &[0x55; 32]).unwrap();
        let bytes = BootstrapBuilder::new(&mut inodes)
            .device_slots(&[slot])
            .build()
            .unwrap();
        fs::write(&bootstrap, bytes).unwrap();
        let reader = Arc::new(ErofsReader::open_metadata_only(&bootstrap).unwrap());
        let expected_blocks = reader.superblock().blocks() + 123;
        let filesystem = ErofsFs::new(reader).unwrap();

        assert_eq!(filesystem.total_blocks, expected_blocks);
        if filesystem.reader.superblock().root_nid() != 0 {
            assert_eq!(filesystem.nid_to_ino(0), NID_ZERO_INO);
            assert_eq!(filesystem.ino_to_nid(NID_ZERO_INO), 0);
        }
        assert_eq!(filesystem.ino_to_nid(0), 0);
    }

    #[test]
    fn adopted_sessions_restore_init_opt_outs() {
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
        let filesystem = ErofsFs::new(Arc::new(
            ErofsReader::open_metadata_only(&bootstrap).unwrap(),
        ))
        .unwrap();
        for (negotiated, no_open, no_opendir) in [
            (InitFlags::empty(), false, false),
            (InitFlags::FUSE_NO_OPEN_SUPPORT, true, false),
            (
                InitFlags::FUSE_NO_OPEN_SUPPORT | InitFlags::FUSE_NO_OPENDIR_SUPPORT,
                true,
                true,
            ),
        ] {
            filesystem.restore_init_flags(negotiated);
            assert_eq!(filesystem.no_open.load(Ordering::Relaxed), no_open);
            assert_eq!(filesystem.no_opendir.load(Ordering::Relaxed), no_opendir);
        }
    }

    #[test]
    fn a_kernel_without_the_opt_outs_opens_handles_and_reads_plain_dirents() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir_all(source.join("dir")).unwrap();
        fs::write(source.join("file"), b"data").unwrap();
        std::os::unix::fs::symlink("file", source.join("link")).unwrap();
        let _socket = UnixListener::bind(source.join("sock")).unwrap();
        for name in ["fifo", "chr", "blk"] {
            let path =
                std::ffi::CString::new(source.join(name).into_os_string().into_vec()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(directory.path().join("data")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes =
            build_tree(&source, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();
        let mut devices = Vec::new();
        if let InodeData::Directory(dir) = &mut inodes[0].data {
            for child in &mut dir.children {
                let (file_type, mode) = match child.name.as_slice() {
                    b"chr" => (EROFS_FT_CHRDEV, libc::S_IFCHR),
                    b"blk" => (EROFS_FT_BLKDEV, libc::S_IFBLK),
                    _ => continue,
                };
                child.file_type = file_type;
                devices.push((child.inode_index, mode));
            }
        }
        assert_eq!(devices.len(), 2);
        for (index, mode) in devices {
            inodes[index].mode = (mode | 0o600) as u16;
            inodes[index].data = InodeData::Device { rdev: 0x103 };
        }
        let bootstrap = directory.path().join("bootstrap");
        fs::write(
            &bootstrap,
            BootstrapBuilder::new(&mut inodes).build().unwrap(),
        )
        .unwrap();
        let filesystem = ErofsFs::new(Arc::new(
            ErofsReader::open_metadata_only(&bootstrap).unwrap(),
        ))
        .unwrap();

        let (_session, mut kernel) = Kernel::serve(filesystem);

        let types = [
            ("file", libc::S_IFREG),
            ("dir", libc::S_IFDIR),
            ("link", libc::S_IFLNK),
            ("fifo", libc::S_IFIFO),
            ("sock", libc::S_IFSOCK),
            ("chr", libc::S_IFCHR),
            ("blk", libc::S_IFBLK),
        ];
        let mut nodes = std::collections::HashMap::new();
        for (name, kind) in types {
            let (nodeid, mode) = kernel.lookup(name);
            assert_eq!(mode & libc::S_IFMT, kind, "{name}");
            nodes.insert(name, nodeid);
        }
        let (file, dir, link) = (nodes["file"], nodes["dir"], nodes["link"]);

        let (error, opened) = kernel.open(Opcode::Opendir, FUSE_ROOT_ID, libc::O_DIRECTORY);
        assert_eq!(error, 0);
        assert_eq!(read_u64_at(&opened, 0), 0);
        let open_flags = read_u32_at(&opened, 8);
        assert_eq!(
            open_flags,
            (FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_CACHE_DIR).bits()
        );
        assert_eq!(
            kernel.open(Opcode::Opendir, file, libc::O_DIRECTORY).0,
            -libc::ENOTDIR
        );
        assert_ne!(kernel.open(Opcode::Opendir, u64::MAX / 2, 0).0, 0);

        for size in [4096, 96] {
            let (mut offset, mut listed) = (0, Vec::new());
            loop {
                let entries = kernel.readdir(FUSE_ROOT_ID, offset, size);
                let Some(last) = entries.last() else {
                    break;
                };
                offset = last.3;
                listed.extend(entries);
            }
            let mut names: Vec<_> = listed.iter().map(|entry| entry.0.as_str()).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                [".", "..", "blk", "chr", "dir", "fifo", "file", "link", "sock"],
                "size={size}"
            );
            for (name, kind, ino, _) in &listed {
                let want = match name.as_str() {
                    "." | ".." => (libc::S_IFDIR, FUSE_ROOT_ID),
                    name => (
                        types.iter().find(|(known, _)| *known == name).unwrap().1,
                        nodes[name],
                    ),
                };
                assert_eq!((*kind << 12, *ino), want, "{name}");
            }
        }
        assert_ne!(kernel.request(Opcode::Readdir, u64::MAX / 2, &[0; 40]).0, 0);

        let (error, opened) = kernel.open(Opcode::Open, file, libc::O_RDONLY);
        assert_eq!(error, 0);
        let handle = read_u64_at(&opened, 0);
        assert_eq!(read_u32_at(&opened, 8), FopenFlags::FOPEN_KEEP_CACHE.bits());
        let mut release = vec![0u8; 24];
        release[..8].copy_from_slice(&handle.to_le_bytes());
        assert_eq!(
            kernel.request(Opcode::Release, file, &release),
            (0, Vec::new())
        );
        let access = [libc::R_OK.to_le_bytes(), [0; 4]].concat();
        assert_eq!(
            kernel.request(Opcode::Access, file, &access),
            (0, Vec::new())
        );
        assert_eq!(
            kernel.request(Opcode::Ioctl, file, &[0; 32]),
            (-libc::ENOTTY, Vec::new())
        );
        assert_eq!(
            kernel.request(Opcode::Lseek, file, &[0; 24]),
            (-libc::ENOSYS, Vec::new())
        );
        assert_eq!(
            kernel.request(Opcode::Statx, file, &[0; 24]),
            (-libc::ENOSYS, Vec::new())
        );
        assert_eq!(
            kernel.request(Opcode::Fsync, file, &[0; 16]),
            (-libc::ENOSYS, Vec::new())
        );
        assert_eq!(
            kernel.request(Opcode::Fsyncdir, dir, &[0; 16]),
            (-libc::ENOSYS, Vec::new())
        );
        for flags in [libc::O_WRONLY, libc::O_RDWR] {
            assert_eq!(kernel.open(Opcode::Open, file, flags).0, -libc::EROFS);
        }
        assert_eq!(
            kernel.open(Opcode::Open, dir, libc::O_RDONLY).0,
            -libc::EISDIR
        );
        assert_ne!(kernel.open(Opcode::Open, u64::MAX / 2, libc::O_RDONLY).0, 0);

        assert_eq!(
            kernel.request(Opcode::Readlink, link, &[]),
            (0, b"file".to_vec())
        );
        assert_ne!(kernel.request(Opcode::Readlink, u64::MAX / 2, &[]).0, 0);
        assert_ne!(kernel.request(Opcode::Getattr, u64::MAX / 2, &[0; 16]).0, 0);
    }

    #[test]
    fn lookup_nid_resolves_dot_on_every_inode_and_names_only_in_directories() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir_all(source.join("dir")).unwrap();
        fs::write(source.join("file"), b"data").unwrap();
        fs::write(source.join("dir/child"), b"").unwrap();
        std::os::unix::fs::symlink("file", source.join("link")).unwrap();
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
        let filesystem = ErofsFs::new(Arc::new(
            ErofsReader::open_metadata_only(&bootstrap).unwrap(),
        ))
        .unwrap();
        let root = filesystem.reader.superblock().root_nid();
        let nid = |parent, name: &str| {
            filesystem
                .lookup_nid(parent, name.as_bytes())
                .unwrap()
                .unwrap()
        };
        let (file, dir, link) = (nid(root, "file"), nid(root, "dir"), nid(root, "link"));

        for inode in [root, file, dir, link, nid(dir, "child")] {
            assert_eq!(nid(inode, "."), inode);
            assert_eq!(nid(inode, "/"), inode);
        }
        assert_eq!(nid(dir, ".."), root);
        assert_eq!(nid(root, ".."), root);
        assert_eq!(filesystem.lookup_nid(root, b"missing").unwrap(), None);
        for inode in [file, link] {
            for name in ["..", "child"] {
                let err = filesystem.lookup_nid(inode, name.as_bytes()).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR), "{name}");
            }
        }
    }

    #[test]
    fn derive_inode_generation_folds_superblock_uuid() {
        let cancelling_uuid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ];
        let mut distinct_uuid = cancelling_uuid;
        distinct_uuid[0] ^= 0x55;

        let test_cases = [
            ([0u8; EROFS_UUID_SIZE], 0u32),
            (cancelling_uuid, 1u32),
            (distinct_uuid, 0x55u32),
        ];

        for (uuid, expected) in test_cases {
            assert_eq!(derive_inode_generation(&uuid), expected);
            assert_eq!(
                derive_inode_generation(&uuid),
                derive_inode_generation(&uuid)
            );
        }
    }

    #[test]
    fn lookup_reports_root_generation_zero_and_resolves_disconnected_slash() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file"), b"x").unwrap();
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
        let filesystem = ErofsFs::new(Arc::new(
            ErofsReader::open_metadata_only(&bootstrap).unwrap(),
        ))
        .unwrap();
        let expected_generation = filesystem.inode_generation.0;
        assert_ne!(expected_generation, 0);
        assert_eq!(filesystem.entry_generation(FUSE_ROOT_ID), Generation(0));
        assert_eq!(
            filesystem.entry_generation(FUSE_ROOT_ID + 1),
            Generation(expected_generation)
        );

        let (_session, mut kernel) = Kernel::serve(filesystem);

        for name in [b".\0".as_slice(), b"/\0".as_slice()] {
            let (error, entry) = kernel.request(Opcode::Lookup, FUSE_ROOT_ID, name);
            assert_eq!(error, 0);
            assert_eq!(read_u64_at(&entry, 0), FUSE_ROOT_ID);
            assert_eq!(read_u64_at(&entry, 8), 0);
        }

        let (error, entry) = kernel.request(Opcode::Lookup, FUSE_ROOT_ID, b"file\0");
        assert_eq!(error, 0);
        let file_ino = read_u64_at(&entry, 0);
        assert_ne!(file_ino, FUSE_ROOT_ID);
        assert_eq!(read_u64_at(&entry, 8), expected_generation);

        let (error, entry) = kernel.request(Opcode::Lookup, file_ino, b"/\0");
        assert_eq!(error, 0);
        assert_eq!(read_u64_at(&entry, 0), file_ino);
        assert_eq!(read_u64_at(&entry, 8), expected_generation);
    }

    #[test]
    fn directory_pagination_preserves_entries_and_cookies() {
        for (child_count, layout) in [
            (0, EROFS_INODE_FLAT_INLINE),
            (105, EROFS_INODE_FLAT_PLAIN),
            (120, EROFS_INODE_FLAT_INLINE),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let source = directory.path().join("source");
            fs::create_dir(&source).unwrap();
            let mut names = vec![b".".to_vec(), b"..".to_vec()];
            for index in 0..child_count {
                let name = format!("{index:04}-{}", "n".repeat(60));
                fs::write(source.join(&name), b"").unwrap();
                names.push(name.into_bytes());
            }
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
            let filesystem = ErofsFs::new(Arc::new(
                ErofsReader::open_metadata_only(&bootstrap).unwrap(),
            ))
            .unwrap();
            let nid = filesystem.reader.superblock().root_nid();
            let inode = filesystem.reader.inode(nid).unwrap();
            assert_eq!(inode.data_layout(), layout);
            if child_count > 0 {
                assert!(inode.size() > EROFS_BLOCK_SIZE as u64);
            }
            let expected: Vec<_> = filesystem
                .reader
                .read_dir(nid, &inode)
                .unwrap()
                .into_iter()
                .map(|entry| (entry.nid, entry.file_type, entry.name))
                .collect();
            assert_eq!(
                expected.iter().map(|entry| &entry.2).collect::<Vec<_>>(),
                names.iter().collect::<Vec<_>>()
            );
            assert_eq!(expected[0], (nid, EROFS_FT_DIR, b".".to_vec()));
            assert_eq!(expected[1], (nid, EROFS_FT_DIR, b"..".to_vec()));

            let ino = INodeNo(FUSE_ROOT_ID);
            for capacity in [1, 2, 7, 53, 54, 55, 200] {
                let mut offset = 0;
                let mut seen = Vec::new();
                let mut cookies = Vec::new();
                loop {
                    let mut accepted = 0;
                    let mut calls = 0;
                    filesystem
                        .for_each_dir_entry(ino, offset, |nid, ft, name, next| {
                            calls += 1;
                            if accepted == capacity {
                                return Ok(false);
                            }
                            let child = filesystem.reader.inode(nid)?;
                            let attr = filesystem.make_attr(nid, &child);
                            assert_eq!(attr.kind, erofs_ft_to_kind(ft));
                            assert!(next > offset);
                            offset = next;
                            cookies.push(next);
                            seen.push((nid, ft, name.to_vec()));
                            accepted += 1;
                            Ok(true)
                        })
                        .unwrap();
                    assert!(calls <= capacity + 1);
                    assert!(seen.len() <= expected.len());
                    if accepted == 0 {
                        break;
                    }
                }
                assert_eq!(
                    seen, expected,
                    "children={child_count}, capacity={capacity}"
                );
                assert_eq!(cookies[0], EROFS_DIRENT_SIZE as u64);
                assert_eq!(offset, inode.size());
                if child_count > 0 {
                    assert_eq!(cookies[53], EROFS_BLOCK_SIZE as u64);
                    assert_eq!(
                        cookies[54],
                        (EROFS_BLOCK_SIZE as usize + EROFS_DIRENT_SIZE) as u64
                    );
                }
                let successor = ErofsFs::new(Arc::new(
                    ErofsReader::open_metadata_only(&bootstrap).unwrap(),
                ))
                .unwrap();
                for (index, cookie) in cookies.iter().copied().enumerate() {
                    let mut next_entry = None;
                    successor
                        .for_each_dir_entry(ino, cookie, |nid, ft, name, _| {
                            next_entry = Some((nid, ft, name.to_vec()));
                            Ok(false)
                        })
                        .unwrap();
                    assert_eq!(next_entry.as_ref(), expected.get(index + 1));
                }
            }

            let mut calls = 0;
            filesystem
                .for_each_dir_entry(ino, 0, |_, _, name, _| {
                    calls += 1;
                    assert_eq!(name, b".");
                    Ok(false)
                })
                .unwrap();
            assert_eq!(calls, 1);
            let err = filesystem
                .for_each_dir_entry(ino, 0, |_, _, _, _| {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                })
                .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EIO));
            filesystem
                .for_each_dir_entry(ino, u64::MAX, |_, _, _, _| {
                    panic!("offset past EOF must not yield entries")
                })
                .unwrap();
        }
    }
}
