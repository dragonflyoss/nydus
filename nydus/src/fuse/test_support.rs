//! The kernel end of a FUSE session over a socketpair, for tests of requests
//! no mounted kernel sends.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use nydus_format::utils::bytes::{read_u32_at, read_u64_at};

/// The requests a test sends.
#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum Opcode {
    Lookup = 1,
    Getattr = 3,
    Readlink = 5,
    Open = 14,
    Read = 15,
    Statfs = 17,
    Release = 18,
    Fsync = 20,
    Getxattr = 22,
    Listxattr = 23,
    Opendir = 27,
    Readdir = 28,
    Fsyncdir = 30,
    Access = 34,
    Destroy = 38,
    Ioctl = 39,
    Lseek = 46,
    Statx = 52,
}

/// Sends raw FUSE requests and returns each reply's errno and payload.
pub(crate) struct Kernel {
    stream: UnixStream,
    unique: u64,
}

impl Kernel {
    /// Serves `filesystem` to a kernel of protocol 7.31 that negotiated no
    /// flag: neither FUSE_NO_OPEN_SUPPORT, FUSE_NO_OPENDIR_SUPPORT nor
    /// readdirplus.
    pub(crate) fn serve<FS>(filesystem: FS) -> (fuser::BackgroundSession, Self)
    where
        FS: fuser::Filesystem + Send + Sync + 'static,
    {
        let (session, kernel) = Self::handshake(filesystem);
        (session.spawn().unwrap(), kernel)
    }

    pub(crate) fn handshake<FS>(filesystem: FS) -> (fuser::Session<FS>, Self)
    where
        FS: fuser::Filesystem + Send + Sync + 'static,
    {
        let (daemon, mut stream) = UnixStream::pair().unwrap();
        let mut init = Vec::with_capacity(56);
        init.extend_from_slice(&56u32.to_le_bytes());
        // FUSE_INIT = 26
        init.extend_from_slice(&26u32.to_le_bytes());
        init.extend_from_slice(&1u64.to_le_bytes());
        init.extend_from_slice(&0u64.to_le_bytes());
        init.extend_from_slice(&[0; 16]);
        init.extend_from_slice(&7u32.to_le_bytes());
        init.extend_from_slice(&31u32.to_le_bytes());
        init.extend_from_slice(&0u32.to_le_bytes());
        init.extend_from_slice(&0u32.to_le_bytes());
        stream.write_all(&init).unwrap();

        let session = fuser::Session::from_fd(
            filesystem,
            OwnedFd::from(daemon),
            fuser::SessionACL::All,
            fuser::Config::default(),
        )
        .unwrap();

        let mut kernel = Self { stream, unique: 1 };
        let (error, unique, _) = kernel.message();
        assert_eq!((error, unique), (0, 1));
        (session, kernel)
    }

    pub(crate) fn request(&mut self, opcode: Opcode, nodeid: u64, body: &[u8]) -> (i32, Vec<u8>) {
        self.unique += 1;
        let mut request = Vec::with_capacity(40 + body.len());
        request.extend_from_slice(&((40 + body.len()) as u32).to_le_bytes());
        request.extend_from_slice(&(opcode as u32).to_le_bytes());
        request.extend_from_slice(&self.unique.to_le_bytes());
        request.extend_from_slice(&nodeid.to_le_bytes());
        // uid, gid, pid and padding.
        request.extend_from_slice(&[0; 16]);
        request.extend_from_slice(body);
        self.stream.write_all(&request).unwrap();

        let (error, unique, payload) = self.message();
        assert_eq!(unique, self.unique);
        (error, payload)
    }

    /// The next message the daemon sent: a reply's errno, or a notification's
    /// code, then the request it answers (0 for a notification) and the
    /// payload.
    pub(crate) fn message(&mut self) -> (i32, u64, Vec<u8>) {
        let mut header = [0u8; 16];
        self.stream.read_exact(&mut header).unwrap();
        let mut payload = vec![0; read_u32_at(&header, 0) as usize - header.len()];
        self.stream.read_exact(&mut payload).unwrap();
        (
            read_u32_at(&header, 4) as i32,
            read_u64_at(&header, 8),
            payload,
        )
    }

    /// Looks `name` up in the root and returns its node id and mode.
    pub(crate) fn lookup(&mut self, name: &str) -> (u64, u32) {
        let (error, entry) = self.request(
            Opcode::Lookup,
            fuser::INodeNo::ROOT.0,
            &[name.as_bytes(), b"\0"].concat(),
        );
        assert_eq!(error, 0, "{name}");
        (read_u64_at(&entry, 0), read_u32_at(&entry, 100))
    }

    pub(crate) fn open(&mut self, opcode: Opcode, nodeid: u64, flags: i32) -> (i32, Vec<u8>) {
        self.request(opcode, nodeid, &[flags.to_le_bytes(), [0; 4]].concat())
    }

    /// One READDIR of at most `size` bytes from `offset`: the entries as
    /// (name, d_type, ino, next offset).
    pub(crate) fn readdir(
        &mut self,
        nodeid: u64,
        offset: u64,
        size: u32,
    ) -> Vec<(String, u32, u64, u64)> {
        let mut body = vec![0u8; 40];
        body[8..16].copy_from_slice(&offset.to_le_bytes());
        body[16..20].copy_from_slice(&size.to_le_bytes());
        let (error, mut reply) = self.request(Opcode::Readdir, nodeid, &body);
        assert_eq!(error, 0);
        assert!(reply.len() <= size as usize);
        let mut entries = Vec::new();
        while !reply.is_empty() {
            let (ino, next) = (read_u64_at(&reply, 0), read_u64_at(&reply, 8));
            let (name_len, kind) = (read_u32_at(&reply, 16) as usize, read_u32_at(&reply, 20));
            let name = String::from_utf8(reply[24..24 + name_len].to_vec()).unwrap();
            entries.push((name, kind, ino, next));
            reply.drain(..(24 + name_len).next_multiple_of(8));
        }
        entries
    }

    /// One READ of `size` bytes at `offset`.
    pub(crate) fn read(&mut self, nodeid: u64, offset: u64, size: u32) -> (i32, Vec<u8>) {
        let mut body = vec![0u8; 40];
        body[8..16].copy_from_slice(&offset.to_le_bytes());
        body[16..20].copy_from_slice(&size.to_le_bytes());
        self.request(Opcode::Read, nodeid, &body)
    }

    pub(crate) fn destroy(&mut self) {
        assert_eq!(self.request(Opcode::Destroy, 0, &[]), (0, Vec::new()));
    }
}
