use clap::Parser;
use fuser::{Config as FuseConfig, MountOption, SessionACL};
use nydus::api_server::ApiServer;
use nydus::error::{Context, Error, Result};
use nydus::fuse::{ErofsFs, FuseService};
use nydus::sdnotify;
use nydus::signal;
use nydus_backend::{Backend, Local};
use nydus_config::{BackendConfig, Config, PrefetchConfig, PrefetchScope};
use nydus_core::{CacheOptions, ErofsReader, OndemandRecorder};
use nydus_storage::prefetch::BlobPrefetcher;
use nydus_telemetry::logging::init_tracing;
use nydus_telemetry::metrics::Metrics;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tracing::{error, info, warn, Level};

use super::{default_log_dir, default_parallelism, NAME};

/// The subcommand of fuse.
#[derive(Debug, Clone, Parser)]
pub struct FuseCommand {
    #[arg(
        long,
        env = "NYDUS_FUSE_BLOB_DIR",
        help = "Specify the content-addressed store directory holding the blobs recorded in the bootstrap, named by their SHA256"
    )]
    blob_dir: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_FUSE_CACHE_DIR",
        help = "Specify the directory path for persistent chunk cache files"
    )]
    cache_dir: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_FUSE_CONFIG",
        help = "Specify the file path to a YAML storage config providing backend/cache directories and prefetch options. When set, --blob-dir and --cache-dir can be omitted"
    )]
    config: Option<PathBuf>,

    #[arg(
        long,
        default_value_t = false,
        env = "NYDUS_FUSE_PREFETCH",
        help = "Specify whether to enable background blob prefetch after mounting. Off by default; when --config is provided, the config's `prefetch.scope` also turns it on"
    )]
    prefetch: bool,

    #[arg(
        long,
        env = "NYDUS_FUSE_BOOTSTRAP",
        help = "Specify the file path to nydus bootstrap"
    )]
    bootstrap: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_FUSE_BLOB",
        help = "Specify the file path to nydus blob"
    )]
    blob: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_FUSE_MOUNTPOINT",
        help = "Specify the directory path to mount nydus filesystem"
    )]
    mountpoint: PathBuf,

    #[arg(
        long,
        hide = true,
        default_value_t = default_threads(),
        env = "NYDUS_FUSE_THREADS",
        help = "Specify the number of worker threads"
    )]
    threads: usize,

    #[arg(
        long,
        hide = true,
        default_value = "nydus",
        env = "NYDUS_FUSE_FSNAME",
        help = "Specify the filesystem name shown in /proc/mounts SOURCE column"
    )]
    fsname: String,

    #[arg(
        long,
        env = "NYDUS_FUSE_APISERVER",
        help = "Optionally serve metrics and daemon API on this Unix socket, e.g. `unix:///run/nydus/api.sock`"
    )]
    apiserver: Option<String>,

    #[arg(
        short = 'l',
        long,
        default_value = "info",
        env = "NYDUS_FUSE_LOG_LEVEL",
        help = "Specify the logging level [trace, debug, info, warn, error]"
    )]
    log_level: Level,

    #[arg(
        long,
        default_value_os_t = default_log_dir(),
        env = "NYDUS_FUSE_LOG_DIR",
        help = "Specify the log directory"
    )]
    log_dir: PathBuf,

    #[arg(
        long,
        default_value_t = 6,
        env = "NYDUS_FUSE_LOG_MAX_FILES",
        help = "Specify the max number of log files"
    )]
    log_max_files: usize,

    #[arg(
        long,
        hide = true,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        env = "NYDUS_FUSE_CONSOLE",
        help = "Specify whether to print log"
    )]
    console: bool,
}

/// Determine the default number of worker threads for FUSE mounting, clamped to a reasonable
/// range.
fn default_threads() -> usize {
    default_parallelism(4, 16)
}

/// Implement the execute for FuseCommand.
impl FuseCommand {
    /// Executes the fuse sub command, mounting the nydus image through FUSE
    /// and serving it until a termination signal arrives.
    pub fn execute(&self) -> Result<()> {
        let signals = signal::register_termination_signals()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = shutdown.clone();
        let signal_thread = signal::spawn_signal_thread("fuse", signals, move || {
            stop.store(true, Ordering::Release);
        })?;
        let result = self.run(shutdown);
        signal_thread.shutdown()?;
        result
    }

    fn run(&self, shutdown: Arc<AtomicBool>) -> Result<()> {
        if let Some(address) = self.apiserver.as_deref() {
            nydus::parse_unix_address(address)?;
        }

        // Initialize tracing.
        let _guards = init_tracing(
            NAME,
            self.log_dir.clone(),
            self.log_level,
            self.log_max_files,
            self.console,
        )?;

        self.serve(shutdown)
            .inspect_err(|err| error!("nydus fuse failed: {}", err.report()))
    }

    /// Mounts the image and serves it until `shutdown` is set.
    fn serve(&self, shutdown: Arc<AtomicBool>) -> Result<()> {
        // Load the optional storage config. CLI flags take precedence over config
        // values, so --blob-dir/--cache-dir override the backend/cache directories.
        let storage_config = match &self.config {
            Some(path) => Some(Config::load(path)?),
            None => None,
        };

        let cache_dir = if let Some(dir) = self.cache_dir.clone() {
            Some(dir)
        } else {
            storage_config
                .as_ref()
                .and_then(|config| config.storage.dir.clone())
        };

        let mut prefetch = storage_config
            .as_ref()
            .map(|config| config.prefetch.clone())
            .unwrap_or_else(|| PrefetchConfig {
                scope: PrefetchScope::None,
                ..PrefetchConfig::default()
            });
        // `--prefetch` forces prefetch on when the config disables it.
        if prefetch.scope == PrefetchScope::None && self.prefetch {
            prefetch.scope = PrefetchScope::default();
        }

        // Build the blob backend. A direct `--blob <path>` is self-contained and
        // needs no backend. Otherwise a `--bootstrap` is served by either an
        // explicit `--blob-dir` (local backend) or the backend from `--config`.
        // The mount serves one image, so one `Metrics` and one ondemand record
        // cover it all.
        let metrics = Arc::new(Metrics::new());
        let ondemand_recorder = Arc::new(OndemandRecorder::default());
        let runtime;
        let backend: Option<Arc<dyn Backend>> = if self.blob.is_some() {
            None
        } else if let Some(dir) = self.blob_dir.as_ref() {
            if !dir.is_dir() {
                return Err(Error::InvalidParameter(format!(
                    "blob-dir {} is not a directory",
                    dir.display()
                )));
            }
            Some(Arc::new(Local::new(dir.clone(), metrics.clone())))
        } else if let Some(config) = storage_config.as_ref() {
            // Build the tokio runtime a registry backend runs on, after the signals are registered.
            runtime = match &config.backend {
                BackendConfig::Registry(_) => Some(Runtime::new()?),
                BackendConfig::Local(_) => None,
            };
            Some(
                <dyn Backend>::new(
                    config,
                    metrics.clone(),
                    runtime.as_ref().map(Runtime::handle).cloned(),
                )
                .context("failed to build blob backend")?,
            )
        } else {
            None
        };

        if let Some(cache_dir) = &cache_dir {
            if cache_dir.exists() && !cache_dir.is_dir() {
                return Err(Error::InvalidParameter(format!(
                    "cache-dir {} is not a directory",
                    cache_dir.display()
                )));
            }
        }

        let cache_options = storage_config
            .as_ref()
            .map(|config| CacheOptions::from(&config.storage))
            .unwrap_or_default();
        let reader = match (&self.blob, &self.bootstrap, backend.clone()) {
            // A self-contained full blob still wants the decoded-chunk-group
            // cache: without it every read decodes from the blob in place.
            (Some(blob), None, _) => ErofsReader::open_blob(
                blob,
                cache_dir.as_deref(),
                Some(ondemand_recorder.clone()),
                metrics,
                cache_options,
            ),
            (None, Some(bootstrap), Some(backend)) => ErofsReader::open_bootstrap(
                bootstrap,
                backend,
                cache_dir.as_deref(),
                Some(ondemand_recorder.clone()),
                cache_options,
            ),
            _ => {
                return Err(Error::InvalidParameter(
                    "fuse expects either --blob <path> or --bootstrap <path> with a backend from --blob-dir or --config".to_string(),
                ))
            }
        }
        .context("failed to open EROFS image")?;

        let reader = Arc::new(reader);
        let fs = ErofsFs::new(reader.clone()).context("failed to initialize FUSE filesystem")?;
        let mut config = FuseConfig::default();
        // Matches nydus v2's fuse_kern_mount: a container rootfs is read by uids
        // other than the daemon's, setuid binaries in the image have to keep
        // working, and nothing on a read-only image can record an access time.
        // fuser's default ACL rejects every request from another uid in userspace,
        // before the kernel's own permission check is ever reached.
        config.acl = SessionACL::All;
        config.mount_options = vec![
            MountOption::RO,
            MountOption::FSName(self.fsname.clone()),
            MountOption::DefaultPermissions,
            MountOption::Suid,
            MountOption::NoAtime,
        ];
        config.n_threads = Some(self.threads);
        config.clone_fd = true;

        // Start the watchdog keep-alive before mounting: a daemon that cannot
        // keep it up fails here, with no mount for the service manager's kill
        // to take down.
        let mut sdnotify = sdnotify::Client::from_env();
        if let Some(client) = &mut sdnotify {
            client.start()?;
        }

        // Bind the API socket before mounting so an invalid or unwritable path
        // fails without mounting and tearing down FUSE, then start serving once
        // the mount is live so `/healthy` never answers early.
        let mut api_server = match self.apiserver.as_deref() {
            Some(address) => Some(
                ApiServer::new(
                    address,
                    reader.metrics().clone(),
                    ondemand_recorder,
                    backend,
                )
                .context("failed to bind apiserver")?,
            ),
            None => None,
        };

        let service = FuseService::mount(fs, &self.mountpoint, &config)?;
        if let Some(server) = &mut api_server {
            server.serve().context("failed to start apiserver")?;
        }

        if let Some(client) = &sdnotify {
            client.notify_ready();
        }

        let mut prefetch_interrupt = None;
        if prefetch.scope == PrefetchScope::None {
            info!("blob prefetch disabled (enable with --prefetch or the config's prefetch.scope)");
        } else if cache_dir.is_none() {
            info!("blob prefetch disabled: diskless reads have no cache to warm (set --cache-dir or storage.dir)");
        } else {
            let prefetcher = BlobPrefetcher::new(
                reader.blob_caches(),
                reader.prefetch_blob_indexes(),
                prefetch.concurrent_blob_count,
                prefetch.concurrent_request_count,
                prefetch.scope,
                prefetch.request_timeout,
            )
            .delay(prefetch.delay);
            let interrupt = prefetcher.interrupt();
            match prefetcher.spawn() {
                Ok(_handle) => {
                    prefetch_interrupt = Some(interrupt);
                    info!(
                        "started blob prefetch (concurrent_blob_count={}, concurrent_request_count={}, scope={:?}, delay={:?})",
                        prefetch.concurrent_blob_count,
                        prefetch.concurrent_request_count,
                        prefetch.scope,
                        prefetch.delay
                    );
                }
                Err(err) => warn!("failed to start blob prefetch: {}", err),
            }
        }

        let result = service
            .serve(&shutdown, sdnotify.as_ref())
            .context("fuse session failed");
        if let Some(server) = api_server {
            server.shutdown();
        }

        // The filesystem is unmounted: wind down the detached prefetch thread,
        // then refresh blob GC lock timestamps even if it still holds an
        // `Arc<BlobCaches>` clone.
        if let Some(interrupt) = prefetch_interrupt {
            interrupt.store(true, Ordering::Release);
        }

        reader.blob_caches().refresh_gc_locks();

        result
    }
}
