//! FUSE frontend for nydus images: the [`ErofsFs`] filesystem
//! implementation and the [`FuseService`] mount/serve lifecycle.

pub mod fs;
pub mod service;
#[cfg(test)]
pub(crate) mod test_support;

pub use fs::ErofsFs;
pub use service::FuseService;
