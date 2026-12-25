//! Post-mount blob prefetch: warms the local caches with the priority blobs
//! declared in the image (and optionally every remaining blob) so on-demand
//! reads hit the cache instead of the backend.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::{info, warn};

use nydus_backend::ReadKind;
use nydus_config::PrefetchScope;

use crate::cache::BlobCaches;

/// Drives blob-level prefetch after a nydus filesystem is mounted.
///
/// Workflow:
/// 1. Open every blob's cache concurrently in priority order and resolve
///    [`PrefetchScope::Auto`]: [`PrefetchScope::Ondemand`] when any blob is an
///    ondemand blob, otherwise [`PrefetchScope::All`].
/// 2. Stream any ondemand blobs first (sequentially, in priority order) into
///    the source blobs' caches so the hot set lands without competing for
///    bandwidth and whole-blob pulls skip groups already filled.
/// 3. When the scope resolves to [`PrefetchScope::All`], prefetch the remaining
///    blobs concurrently in priority order with a worker pool, after
///    [`Self::delay`].
///
/// A blob whose prefetch fails is logged and skipped; the backend itself
/// retries a read it could not serve once, hours later.
/// [`Self::observer`] hands every result to a caller that needs all of
/// them, as `nydus preheat` does without a mount.
pub struct BlobPrefetcher {
    /// The blob caches populated during prefetch.
    caches: Arc<BlobCaches>,

    /// The priority-ordered blob indexes to prefetch.
    blob_indexes: Vec<u16>,

    /// The maximum number of blobs prefetched concurrently.
    concurrent_blob_count: usize,

    /// The maximum number of concurrent range requests per blob.
    concurrent_request_count: usize,

    /// The configured prefetch scope.
    scope: PrefetchScope,

    /// The per-blob prefetch timeout; `0s` disables the bound.
    timeout: Duration,

    /// The cooperative interrupt flag: once raised, no new blob is started and
    /// the blobs in flight stop before their next batch.
    interrupt: Arc<AtomicBool>,

    /// The observer of every blob's prefetch result, refer to [`Self::observer`].
    observer: Option<PrefetchObserver>,

    /// The delay of every blob but the ondemand ones, refer to [`Self::delay`].
    delay: Duration,
}

/// The observer of a prefetch: called with the index of a blob and the result
/// of its prefetch.
type PrefetchObserver = Arc<dyn Fn(u16, &io::Result<()>) + Send + Sync>;

/// Implements the blob prefetcher.
impl BlobPrefetcher {
    /// The interval between two checks of the interrupt flag during the delay.
    const INTERRUPT_POLL_INTERVAL: Duration = Duration::from_millis(200);

    /// `blob_indexes` is typically the priority-ordered result of
    /// `ErofsReader::prefetch_blob_indexes`, and `caches` the matching cache
    /// set (`ErofsReader::blob_caches`).
    pub fn new(
        caches: Arc<BlobCaches>,
        blob_indexes: Vec<u16>,
        concurrent_blob_count: usize,
        concurrent_request_count: usize,
        scope: PrefetchScope,
        timeout: Duration,
    ) -> Self {
        Self {
            caches,
            blob_indexes,
            concurrent_blob_count,
            concurrent_request_count,
            scope,
            timeout,
            interrupt: Arc::new(AtomicBool::new(false)),
            observer: None,
            delay: Duration::ZERO,
        }
    }

    /// Reports the result of every blob's prefetch to `observer`, on the
    /// thread that prefetched the blob. With the interrupt flag, a caller that
    /// needs every blob can stop at the first one that fails instead of
    /// having it skipped.
    #[must_use]
    pub fn observer(
        mut self,
        observer: impl Fn(u16, &io::Result<()>) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Prefetches every blob but the ondemand ones only once `delay` passed
    /// since the start of the prefetch: `0s` by default, for no delay.
    #[must_use]
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Returns a handle to this prefetcher's interrupt flag. Storing `true`
    /// starts no new blob and stops the blobs in flight before their next
    /// batch, so a prefetch thread winds down on unmount or failure.
    pub fn interrupt(&self) -> Arc<AtomicBool> {
        self.interrupt.clone()
    }

    /// Spawn a background thread that drives the whole prefetch workflow. The
    /// returned handle may be detached by the caller.
    pub fn spawn(self) -> io::Result<JoinHandle<()>> {
        thread::Builder::new()
            .name("nydus_prefetch".to_string())
            .spawn(move || self.run())
    }

    /// Drive the whole prefetch workflow synchronously on the calling thread:
    /// ondemand blobs first (sequentially, in priority order), then (when the
    /// scope resolves to [`PrefetchScope::All`]) the remaining blobs
    /// concurrently in priority order. Per-blob failures are logged and skipped.
    pub fn run(self) {
        if self.scope == PrefetchScope::None
            || self.interrupt.load(Ordering::Acquire)
            || self.blob_indexes.is_empty()
        {
            return;
        }

        // Open caches concurrently alongside the ondemand scan and Phase 1 so
        // metadata round trips overlap; join before Phase 2.
        let now = Instant::now();
        let next = AtomicUsize::new(0);
        let (scope, regular_blobs) = thread::scope(|scope| {
            self.spawn_blob_workers(
                scope,
                "nydus_blob_open",
                &self.blob_indexes,
                &next,
                |blob_index| {
                    if let Err(err) = self.caches.cache(blob_index, ReadKind::Prefetch) {
                        warn!("failed to open blob {} cache: {}", blob_index, err);
                    }
                },
            );

            let mut ondemand_blobs = Vec::new();
            let mut regular_blobs = Vec::new();
            for &blob_index in &self.blob_indexes {
                if self.interrupt.load(Ordering::Acquire) {
                    break;
                }

                match self.caches.is_ondemand(blob_index) {
                    Ok(true) => ondemand_blobs.push(blob_index),
                    Ok(false) => regular_blobs.push(blob_index),
                    Err(err) => {
                        warn!("failed to inspect blob {}: {}", blob_index, err);
                        regular_blobs.push(blob_index);
                    }
                }
            }

            let scope = match self.scope {
                PrefetchScope::Auto if !ondemand_blobs.is_empty() => PrefetchScope::Ondemand,
                PrefetchScope::Auto => PrefetchScope::All,
                scope => scope,
            };
            if self.scope == PrefetchScope::Auto {
                info!("prefetch scope auto resolved to {:?}", scope);
            }

            // Phase 1: stream ondemand blobs sequentially in priority order.
            for blob_index in ondemand_blobs {
                if self.interrupt.load(Ordering::Acquire) {
                    break;
                }
                self.prefetch_blob(blob_index);
            }

            (scope, regular_blobs)
        });

        // Phase 2: prefetch remaining blobs concurrently in priority order.
        if self.interrupt.load(Ordering::Acquire)
            || scope != PrefetchScope::All
            || regular_blobs.is_empty()
        {
            return;
        }

        // Wait before a worker takes the prefetch lock of its blob.
        while let Some(remaining) = self.delay.checked_sub(now.elapsed()) {
            if self.interrupt.load(Ordering::Acquire) {
                return;
            }

            thread::sleep(remaining.min(Self::INTERRUPT_POLL_INTERVAL));
        }

        let next = AtomicUsize::new(0);
        thread::scope(|scope| {
            self.spawn_blob_workers(
                scope,
                "nydus_prefetch_worker",
                &regular_blobs,
                &next,
                |blob_index| self.prefetch_blob(blob_index),
            );
        });
    }

    /// Spawns up to `concurrent_blob_count` scoped workers walking
    /// `blob_indexes` in order via `next`.
    fn spawn_blob_workers<'scope, 'env, F>(
        &'env self,
        scope: &'scope thread::Scope<'scope, 'env>,
        name: &str,
        blob_indexes: &'env [u16],
        next: &'env AtomicUsize,
        job: F,
    ) where
        F: Fn(u16) + Copy + Send + 'env,
    {
        for _ in 0..self.concurrent_blob_count.min(blob_indexes.len()) {
            if let Err(err) =
                thread::Builder::new()
                    .name(name.to_string())
                    .spawn_scoped(scope, move || loop {
                        if self.interrupt.load(Ordering::Acquire) {
                            break;
                        }

                        let Some(&blob_index) =
                            blob_indexes.get(next.fetch_add(1, Ordering::Relaxed))
                        else {
                            break;
                        };

                        job(blob_index);
                    })
            {
                warn!("failed to spawn {}: {}", name, err);
            }
        }
    }

    /// Prefetches a single blob, notifying the observer and recording metrics.
    fn prefetch_blob(&self, blob_index: u16) {
        let metrics = &self.caches.metrics().storage;
        let result = self.caches.prefetch_blob(
            blob_index,
            self.concurrent_request_count,
            self.timeout,
            &self.interrupt,
        );

        if let Some(observer) = &self.observer {
            observer(blob_index, &result);
        }

        match result {
            Ok(()) => {
                metrics.collect_prefetch_task_finished_metrics();
                info!("prefetched blob {}", blob_index);
            }
            Err(err) => {
                metrics.collect_prefetch_task_failure_metrics();
                warn!("failed to prefetch blob {}: {}", blob_index, err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheOptions;
    use std::io::BufRead;
    use std::path::Path;
    use std::sync::{mpsc, Mutex};

    use nydus_backend::{Backend, Local};
    use nydus_format::blob::{BlobMetadata, BlobMetadataCompressor};
    use nydus_format::utils::SHA256_DIGEST_SIZE;
    use nydus_telemetry::metrics::Metrics;
    use nydus_test_utils::blob::FullBlob;
    use nydus_test_utils::fault::{Fault, FaultBackend, FaultRule};
    use nydus_test_utils::metadata::{
        from_chunk_groups, single_chunk_group, single_chunk_group_ondemand,
    };
    use tempfile::tempdir;

    struct FlakyBackend {
        inner: Local,
        failures: usize,
        error: fn() -> io::Error,
        attempts: AtomicUsize,
    }

    impl FlakyBackend {
        fn new(dir: &Path, failures: usize, error: fn() -> io::Error) -> Arc<Self> {
            Arc::new(Self {
                inner: Local::new(dir.to_path_buf(), Arc::new(Metrics::new())),
                failures,
                error,
                attempts: AtomicUsize::new(0),
            })
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }
    }

    impl Backend for FlakyBackend {
        fn metrics(&self) -> &Arc<Metrics> {
            self.inner.metrics()
        }

        fn get_blob_metadata(
            &self,
            blob_id: &[u8; SHA256_DIGEST_SIZE],
        ) -> io::Result<BlobMetadata> {
            self.inner.get_blob_metadata(blob_id)
        }

        fn get(
            &self,
            blob_id: &[u8; SHA256_DIGEST_SIZE],
            offset: u64,
            len: usize,
        ) -> io::Result<Box<dyn BufRead + Send>> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt < self.failures {
                return Err((self.error)());
            }
            self.inner.get(blob_id, offset, len)
        }
    }

    fn prefetcher_over(
        backend: Arc<FlakyBackend>,
        backend_dir: &Path,
        cache_dir: &Path,
        payload: &[u8],
        meta: &BlobMetadata,
    ) -> BlobPrefetcher {
        let full_blob_id = FullBlob::new(payload)
            .with_blob_metadata(meta)
            .with_blob_metadata_file()
            .save_in(backend_dir);
        let caches = Arc::new(
            BlobCaches::new(
                [(0u16, full_blob_id)],
                backend,
                Some(cache_dir),
                None,
                CacheOptions::default(),
            )
            .unwrap(),
        );
        BlobPrefetcher::new(caches, vec![0], 1, 1, PrefetchScope::All, Duration::ZERO)
    }

    fn test_payload() -> (Vec<u8>, BlobMetadata) {
        let payload = vec![0xabu8; 4096];
        let meta = single_chunk_group(&payload);
        (payload, meta)
    }

    #[test]
    fn failed_prefetch_is_skipped_after_one_attempt() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (payload, meta) = test_payload();
        let backend = FlakyBackend::new(backend_dir.path(), usize::MAX, || {
            io::Error::other("ordinary failure")
        });
        let prefetcher = prefetcher_over(
            backend.clone(),
            backend_dir.path(),
            cache_dir.path(),
            &payload,
            &meta,
        );
        prefetcher.run();

        assert_eq!(backend.attempts(), 1);
        let failures: f64 = backend
            .metrics()
            .registry()
            .gather()
            .iter()
            .filter(|family| family.get_name() == "nydus_storage_prefetch_task_failure_total")
            .flat_map(|family| family.get_metric())
            .map(|metric| metric.get_counter().get_value())
            .sum();
        assert_eq!(failures, 1.0);
    }

    #[test]
    fn raised_interrupt_skips_the_prefetch() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (payload, meta) = test_payload();
        let backend = FlakyBackend::new(backend_dir.path(), usize::MAX, || {
            io::Error::other("ordinary failure")
        });
        let prefetcher = prefetcher_over(
            backend.clone(),
            backend_dir.path(),
            cache_dir.path(),
            &payload,
            &meta,
        );
        prefetcher.interrupt().store(true, Ordering::SeqCst);

        prefetcher.run();

        assert_eq!(backend.attempts(), 0);
    }

    struct RecordingBackend {
        inner: Arc<dyn Backend>,
        reads: Mutex<Vec<[u8; SHA256_DIGEST_SIZE]>>,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
    }

    impl Backend for RecordingBackend {
        fn metrics(&self) -> &Arc<Metrics> {
            self.inner.metrics()
        }

        fn get_blob_metadata(
            &self,
            blob_id: &[u8; SHA256_DIGEST_SIZE],
        ) -> io::Result<BlobMetadata> {
            self.inner.get_blob_metadata(blob_id)
        }

        fn get(
            &self,
            blob_id: &[u8; SHA256_DIGEST_SIZE],
            offset: u64,
            len: usize,
        ) -> io::Result<Box<dyn BufRead + Send>> {
            self.reads.lock().unwrap().push(*blob_id);
            let in_flight = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(in_flight, Ordering::SeqCst);
            let reader = self.inner.get(blob_id, offset, len);
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            reader
        }
    }

    fn plain_and_ondemand_blobs(
        backend_dir: &Path,
        cache_dir: &Path,
    ) -> (
        Arc<RecordingBackend>,
        Arc<BlobCaches>,
        [[u8; SHA256_DIGEST_SIZE]; 2],
    ) {
        let (payload, plain_meta) = test_payload();
        let plain_id = FullBlob::new(&payload)
            .with_blob_metadata(&plain_meta)
            .with_blob_metadata_file()
            .save_in(backend_dir);
        let ondemand_meta = single_chunk_group_ondemand(&payload, 1);
        assert!(ondemand_meta.is_ondemand());
        let ondemand_id = FullBlob::new(&payload)
            .with_blob_metadata(&ondemand_meta)
            .with_blob_metadata_file()
            .save_in(backend_dir);
        let backend = Arc::new(RecordingBackend {
            inner: Arc::new(Local::new(
                backend_dir.to_path_buf(),
                Arc::new(Metrics::new()),
            )),
            reads: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });
        let caches = Arc::new(
            BlobCaches::new(
                [(1u16, plain_id), (2u16, ondemand_id)],
                backend.clone(),
                Some(cache_dir),
                None,
                CacheOptions::default(),
            )
            .unwrap(),
        );
        (backend, caches, [plain_id, ondemand_id])
    }

    fn blobs_read(scope: PrefetchScope, blob_indexes: Vec<u16>) -> Vec<u16> {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (backend, caches, ids) = plain_and_ondemand_blobs(backend_dir.path(), cache_dir.path());
        BlobPrefetcher::new(caches, blob_indexes, 2, 1, scope, Duration::ZERO).run();
        let mut order = Vec::new();
        for read in backend.reads.lock().unwrap().iter() {
            let index = if *read == ids[0] { 1 } else { 2 };
            if !order.contains(&index) {
                order.push(index);
            }
        }
        order
    }

    #[test]
    fn scope_none_pulls_nothing_even_with_an_ondemand_blob() {
        assert!(blobs_read(PrefetchScope::None, vec![2, 1]).is_empty());
    }

    #[test]
    fn scope_ondemand_streams_only_the_ondemand_blob() {
        assert_eq!(blobs_read(PrefetchScope::Ondemand, vec![2, 1]), vec![2]);
        assert!(blobs_read(PrefetchScope::Ondemand, vec![1]).is_empty());
    }

    #[test]
    fn scope_all_streams_the_ondemand_blob_before_the_others() {
        let read = blobs_read(PrefetchScope::All, vec![1, 2]);
        assert_eq!(read.first(), Some(&2), "reads: {read:?}");
    }

    #[test]
    fn scope_auto_picks_ondemand_with_an_ondemand_blob_and_all_without() {
        assert_eq!(blobs_read(PrefetchScope::Auto, vec![2, 1]), vec![2]);
        assert_eq!(blobs_read(PrefetchScope::Auto, vec![1]), vec![1]);
    }

    #[test]
    fn run_prefetches_in_priority_order_within_the_concurrency_limits() {
        let test_cases = vec![
            (4, 1, 1, 1, 1),
            (4, 1, 2, 1, 2),
            (2, 1, 4, 1, 2),
            (1, 4, 1, 2, 2),
            (2, 4, 2, 2, 4),
        ];

        for (
            blob_count,
            chunk_group_count,
            concurrent_blob_count,
            concurrent_request_count,
            max_in_flight,
        ) in test_cases
        {
            let cache_dir = tempdir().unwrap();
            let groups: Vec<Vec<Vec<u8>>> = (0..chunk_group_count)
                .map(|fill| vec![vec![fill; 4096]])
                .collect();
            let (data, meta) =
                from_chunk_groups(BlobMetadataCompressor::Zstd, 16384, &groups, None);
            let blobs: Vec<(u16, [u8; SHA256_DIGEST_SIZE])> = (1..=blob_count)
                .map(|id| (u16::from(id), [id; SHA256_DIGEST_SIZE]))
                .collect();
            let mut fault = FaultBackend::in_memory();
            for (_, blob_id) in &blobs {
                fault = fault.with_blob(*blob_id, data.clone(), &meta);
            }
            fault.inject(FaultRule::read(Fault::Delay(Duration::from_millis(100))));
            let backend = Arc::new(RecordingBackend {
                inner: Arc::new(fault),
                reads: Mutex::new(Vec::new()),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
            });
            let caches = Arc::new(
                BlobCaches::new(
                    blobs.clone(),
                    backend.clone(),
                    Some(cache_dir.path()),
                    None,
                    CacheOptions::default(),
                )
                .unwrap(),
            );
            BlobPrefetcher::new(
                caches,
                blobs.iter().map(|(blob_index, _)| *blob_index).collect(),
                concurrent_blob_count,
                concurrent_request_count,
                PrefetchScope::All,
                Duration::ZERO,
            )
            .run();

            let mut order = Vec::new();
            for read in backend.reads.lock().unwrap().iter() {
                if !order.contains(&read[0]) {
                    order.push(read[0]);
                }
            }
            assert_eq!(order.len(), usize::from(blob_count));
            assert!(
                order
                    .iter()
                    .enumerate()
                    .all(|(position, &id)| usize::from(id - 1).abs_diff(position)
                        < concurrent_blob_count),
                "order: {order:?}"
            );
            assert_eq!(backend.max_in_flight.load(Ordering::SeqCst), max_in_flight);
        }
    }

    #[test]
    fn delay_holds_every_blob_but_the_ondemand_ones() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (_backend, caches, _ids) =
            plain_and_ondemand_blobs(backend_dir.path(), cache_dir.path());
        let delay = Duration::from_millis(500);
        let (sender, receiver) = mpsc::channel();
        let now = Instant::now();

        BlobPrefetcher::new(caches, vec![1, 2], 2, 1, PrefetchScope::All, Duration::ZERO)
            .observer(move |blob_index, _| sender.send((blob_index, now.elapsed())).unwrap())
            .delay(delay)
            .run();

        let (blob_index, elapsed) = receiver.recv().unwrap();
        assert_eq!(blob_index, 2);
        assert!(elapsed < delay, "elapsed: {elapsed:?}");
        let (blob_index, elapsed) = receiver.recv().unwrap();
        assert_eq!(blob_index, 1);
        assert!(elapsed >= delay, "elapsed: {elapsed:?}");
    }

    #[test]
    fn interrupt_ends_the_delay_without_a_prefetch() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (payload, meta) = test_payload();
        let backend = FlakyBackend::new(backend_dir.path(), 0, || io::Error::other("unused"));
        let prefetcher = prefetcher_over(
            backend.clone(),
            backend_dir.path(),
            cache_dir.path(),
            &payload,
            &meta,
        )
        .delay(Duration::from_secs(60));
        let interrupt = prefetcher.interrupt();
        let now = Instant::now();

        let handle = prefetcher.spawn().unwrap();
        thread::sleep(Duration::from_millis(50));
        interrupt.store(true, Ordering::Release);
        handle.join().unwrap();

        let elapsed = now.elapsed();
        assert!(elapsed < Duration::from_secs(30), "elapsed: {elapsed:?}");
        assert_eq!(backend.attempts(), 0);
    }

    #[test]
    fn observer_is_told_the_result_of_every_blob() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let (_backend, caches, _ids) =
            plain_and_ondemand_blobs(backend_dir.path(), cache_dir.path());
        let results = Arc::new(Mutex::new(Vec::new()));
        let observed = results.clone();
        BlobPrefetcher::new(caches, vec![1, 2], 2, 1, PrefetchScope::All, Duration::ZERO)
            .observer(move |blob_index, result| {
                observed.lock().unwrap().push((blob_index, result.is_ok()));
            })
            .run();

        let mut results = results.lock().unwrap().clone();
        results.sort_unstable();
        assert_eq!(results, vec![(1, true), (2, true)]);
    }

    #[test]
    fn observer_raising_interrupt_skips_the_remaining_blobs() {
        let backend_dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let ids = [0xabu8, 0xcd].map(|byte| {
            let payload = vec![byte; 4096];
            FullBlob::new(&payload)
                .with_blob_metadata(&single_chunk_group(&payload))
                .with_blob_metadata_file()
                .save_in(backend_dir.path())
        });
        let backend = FlakyBackend::new(backend_dir.path(), usize::MAX, || {
            io::Error::other("ordinary failure")
        });
        let caches = Arc::new(
            BlobCaches::new(
                [(1u16, ids[0]), (2u16, ids[1])],
                backend.clone(),
                Some(cache_dir.path()),
                None,
                CacheOptions::default(),
            )
            .unwrap(),
        );
        let prefetcher =
            BlobPrefetcher::new(caches, vec![1, 2], 1, 1, PrefetchScope::All, Duration::ZERO);
        let interrupt = prefetcher.interrupt();
        let failed = Arc::new(Mutex::new(Vec::new()));
        let observed = failed.clone();
        prefetcher
            .observer(move |blob_index, result| {
                if result.is_err() {
                    interrupt.store(true, Ordering::SeqCst);
                    observed.lock().unwrap().push(blob_index);
                }
            })
            .run();

        assert_eq!(*failed.lock().unwrap(), vec![1]);
        assert_eq!(backend.attempts(), 1);
    }
}
