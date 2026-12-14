//! One-shot image preheat: downloads every blob of an image into the local
//! cache without mounting the image, and reports how far it got through a
//! state file.
//!
//! ```text
//! bootstrap: /var/lib/nydus-snapshotter/snapshots/12/fs/image/image.boot
//! cache dir: /var/lib/nydus-snapshotter/cache/
//!   ├── 9f8e....blob.meta   chunk group table (pre-linked by snapshotter)
//!   ├── 9f8e....blob.data   downloaded decompressed blob chunks
//!   ├── 9f8e....group.map   chunk-group ready bitmap (shared with daemons)
//!   └── 9f8e....gc.lock     flock(LOCK_SH) held while downloading
//! state:     /run/nydus-snapshotter/preheat/a1b2c3.../state.json
//!
//! download every blob (prefetch.scope: all) ──▶ succeeded
//!        │ first blob fails
//!        └────────────────────────────────────▶ failed
//!
//! state.json is atomically replaced on start, every UPDATE_STATE_INTERVAL (5s),
//! and once with the final state.
//! ```
//!
//! The download is the blob prefetch of a mount with `prefetch.scope: all`,
//! so the processes sharing the cache directory see every chunk group the
//! moment it is ready and no blob is fetched by two of them at once.

use nydus_config::PrefetchScope;
use nydus_core::ErofsReader;
use nydus_error::{Context, Error, Result};
use nydus_format::utils::SHA256_DIGEST_SIZE;
use nydus_storage::cache::BlobCaches;
use nydus_storage::prefetch::BlobPrefetcher;
use serde::Serialize;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};
use tracing::{debug, error, info};

/// The interval at which the state file is updated while blobs download.
const UPDATE_STATE_INTERVAL: Duration = Duration::from_secs(5);

/// The preheat of one image.
pub struct Preheat {
    /// The caches of the blobs of the image.
    blob_caches: Arc<BlobCaches>,

    /// The prefetcher that downloads the image's blobs into `blob_caches`.
    blob_prefetcher: BlobPrefetcher,

    /// The blob indexes in download order: priority blobs first, then the rest.
    blob_indexes: Vec<u16>,

    /// The ids of the blobs by index, used to format their digests in the state file.
    blob_ids: HashMap<u16, [u8; SHA256_DIGEST_SIZE]>,

    /// The file path the preheat progress is written to.
    state_file_path: PathBuf,
}

/// Implements the preheat.
impl Preheat {
    /// Creates a new preheat for the image opened by `reader`.
    ///
    /// Downloads up to `concurrent_blob_count` blobs concurrently, issuing up
    /// to `concurrent_request_count` concurrent backend read requests per blob,
    /// each within `request_timeout`, and persists progress to
    /// `state_file_path`.
    pub fn new(
        reader: &ErofsReader,
        concurrent_blob_count: usize,
        concurrent_request_count: usize,
        request_timeout: Duration,
        state_file_path: &Path,
    ) -> Result<Self> {
        let blob_caches = reader.blob_caches();
        let blob_indexes = reader.prefetch_blob_indexes();
        let blob_prefetcher = BlobPrefetcher::new(
            blob_caches.clone(),
            blob_indexes.clone(),
            concurrent_blob_count,
            concurrent_request_count,
            PrefetchScope::All,
            request_timeout,
        );
        let blob_ids = reader
            .blob_infos()?
            .iter()
            .map(|info| (info.blob_index, info.blob_id))
            .collect();

        Ok(Self {
            blob_caches,
            blob_prefetcher,
            blob_indexes,
            blob_ids,
            state_file_path: state_file_path.to_path_buf(),
        })
    }

    /// Downloads every blob of the image into the local cache.
    ///
    /// Returns once all blobs complete or on the first blob failure. Pending
    /// blobs are skipped and the blobs in flight stop before their next batch;
    /// chunks already written remain cached for subsequent retries.
    pub fn run(self) -> Result<()> {
        let Self {
            blob_caches,
            blob_prefetcher,
            blob_indexes,
            blob_ids,
            state_file_path,
        } = self;

        let mut progress = Progress::new(
            blob_indexes
                .iter()
                .map(|blob_index| {
                    let digest = blob_ids
                        .get(blob_index)
                        .map(|blob_id| format!("sha256:{}", hex::encode(blob_id)))
                        .unwrap_or_default();
                    Blob::new(digest)
                })
                .collect(),
        );
        progress.write(&state_file_path)?;

        // Download the blobs as a mount with `prefetch.scope: all` does. The
        // observer raises the interrupt flag on the first failure after
        // queuing it, so the blobs it stops never report before it.
        let (tx, rx) = mpsc::channel();
        let interrupt = blob_prefetcher.interrupt();
        let blob_prefetcher = blob_prefetcher.observer(move |blob_index, result| {
            let event = match result {
                Ok(()) => Event::BlobFinished(blob_index),
                Err(err) => Event::BlobFailed(blob_index, nydus_error::report(err).to_string()),
            };

            if tx.send(event).is_err() {
                debug!("preheat ended, dropped an event");
            }

            if result.is_err() {
                interrupt.store(true, Ordering::Release);
            }
        });

        // Scoped spawning joins the worker before `run` returns, so every
        // early return raises the interrupt flag and the join waits only for
        // the batches in flight.
        let interrupt = blob_prefetcher.interrupt();
        thread::scope(|scope| {
            let (blob_caches, blob_indexes, interrupt) = (&blob_caches, &blob_indexes, &interrupt);
            thread::Builder::new()
                .name("nydus_preheat".to_string())
                .spawn_scoped(scope, move || blob_prefetcher.run())
                .context("failed to spawn the preheat thread")?;

            // Track progress until the preheat thread exits and drops the last
            // sender.
            loop {
                let event = rx.recv_timeout(UPDATE_STATE_INTERVAL);
                progress.update(blob_caches, blob_indexes);

                match event {
                    Ok(Event::BlobFinished(blob_index)) => {
                        if let Some(position) =
                            blob_indexes.iter().position(|index| *index == blob_index)
                        {
                            progress.blobs[position].is_finished = true;
                        }
                    }
                    Ok(Event::BlobFailed(blob_index, reason)) => {
                        interrupt.store(true, Ordering::Release);

                        let blob_name = match blob_ids.get(&blob_index) {
                            Some(blob_id) => format!("blob sha256:{}", hex::encode(blob_id)),
                            None => format!("blob {blob_index}"),
                        };

                        progress.fail(format!("{blob_name}: {reason}"));
                        if let Err(err) = progress.write(&state_file_path) {
                            error!("{}", err.report());
                        }

                        return Err(Error::Backend(progress.description));
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                if let Err(err) = progress.write(&state_file_path) {
                    interrupt.store(true, Ordering::Release);
                    return Err(err);
                }
            }

            // Verify that every blob reported completion before marking success.
            let (finished, count) = (progress.finished_blob_count(), progress.blobs.len());
            if finished != count {
                progress.fail(format!(
                    "preheat ended with {finished} of {count} blobs downloaded"
                ));

                if let Err(err) = progress.write(&state_file_path) {
                    error!("{}", err.report());
                }

                return Err(Error::Runtime(progress.description));
            }

            progress.state = State::Succeeded;
            progress.write(&state_file_path)?;
            info!(
                "preheated {count} blobs, {} bytes",
                progress.content_length()
            );
            Ok(())
        })
    }
}

/// The event reported by the preheat worker thread.
enum Event {
    /// The blob at the index finished downloading.
    BlobFinished(u16),

    /// The blob at the index failed with the given reason.
    BlobFailed(u16, String),
}

/// The state of a preheat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "snake_case")]
enum State {
    /// The blobs are being downloaded.
    Running,

    /// Every blob is in the cache.
    Succeeded,

    /// The preheat ended before every blob was in the cache.
    Failed,
}

/// The progress of one blob of the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct Blob {
    /// The digest of the blob, as the registry names it.
    digest: String,

    /// The uncompressed size of the blob in bytes.
    content_length: u64,

    /// The uncompressed bytes of the blob currently cached.
    finished_content_length: u64,

    /// Whether the blob is downloaded completely.
    is_finished: bool,
}

/// Implements the blob progress.
impl Blob {
    /// Creates the initial progress of the blob with `digest`.
    fn new(digest: String) -> Self {
        Self {
            digest,
            content_length: 0,
            finished_content_length: 0,
            is_finished: false,
        }
    }
}

/// The progress of a preheat, persisted as the state file document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct Progress {
    /// The state of the preheat.
    state: State,

    /// The blobs of the image: priority blobs in declared order, then the rest
    /// by index.
    blobs: Vec<Blob>,

    /// The failure description, empty unless the preheat failed.
    ///
    /// Never holds credentials.
    description: String,

    /// The time the progress was written.
    #[serde(with = "humantime_serde")]
    updated_at: SystemTime,
}

/// Implements the preheat progress.
impl Progress {
    /// Creates a running progress initialized with `blobs`.
    fn new(blobs: Vec<Blob>) -> Self {
        Self {
            state: State::Running,
            blobs,
            description: String::new(),
            updated_at: SystemTime::now(),
        }
    }

    /// Creates a failed progress with `reason` for a preheat that failed before
    /// starting.
    pub fn failed(reason: impl fmt::Display) -> Self {
        Self {
            state: State::Failed,
            blobs: Vec::new(),
            description: reason.to_string(),
            updated_at: SystemTime::now(),
        }
    }

    /// Returns the number of blobs downloaded completely.
    fn finished_blob_count(&self) -> usize {
        self.blobs.iter().filter(|blob| blob.is_finished).count()
    }

    /// Returns the uncompressed size of all blobs in bytes.
    fn content_length(&self) -> u64 {
        self.blobs.iter().map(|blob| blob.content_length).sum()
    }

    /// Updates each blob's cached and total byte counts from `blob_caches`.
    ///
    /// Unopened caches, raw devices, and on-demand blobs have no local cache
    /// size and remain 0.
    fn update(&mut self, blob_caches: &BlobCaches, blob_indexes: &[u16]) {
        for (blob_index, blob) in blob_indexes.iter().zip(&mut self.blobs) {
            if let Some((cached, total)) = blob_caches.cached_bytes(*blob_index) {
                blob.content_length = total;
                blob.finished_content_length = cached;
            }
        }
    }

    /// Marks the progress failed over `reason`.
    fn fail(&mut self, reason: impl fmt::Display) {
        self.state = State::Failed;
        self.description = reason.to_string();
    }

    /// Writes the progress to `path` atomically through a temporary sibling file.
    ///
    /// Stamps `updated_at` before writing so readers see either the previous
    /// document or the new one, never a partial write.
    pub fn write(&mut self, path: &Path) -> Result<()> {
        self.updated_at = SystemTime::now();
        let mut temp_path = path.as_os_str().to_owned();
        temp_path.push(".tmp");
        fs::write(&temp_path, serde_json::to_vec(self)?)
            .and_then(|()| fs::rename(&temp_path, path))
            .with_context(|| format!("failed to write state file {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::*;
    use nydus_backend::ReadKind;
    use nydus_format::blob::BlobMetadataCompressor;
    use nydus_storage::cache::CacheOptions;
    use nydus_test_utils::fault::{Fault, FaultBackend, FaultRule};
    use nydus_test_utils::metadata::from_chunk_groups;
    use std::io;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use tempfile::tempdir;

    const BLOB_IDS: [[u8; SHA256_DIGEST_SIZE]; 2] =
        [[1; SHA256_DIGEST_SIZE], [2; SHA256_DIGEST_SIZE]];

    const CONTENT_LENGTH: u64 = 4 * 4096;

    fn backend() -> Arc<FaultBackend> {
        let groups = vec![vec![vec![0x5a; 4096]], vec![vec![0xa5; 4096]]];
        let (data, blob_metadata) =
            from_chunk_groups(BlobMetadataCompressor::Zstd, 4096, &groups, None);
        Arc::new(
            FaultBackend::in_memory()
                .with_blob(BLOB_IDS[0], data.clone(), &blob_metadata)
                .with_blob(BLOB_IDS[1], data, &blob_metadata),
        )
    }

    fn preheat(backend: Arc<FaultBackend>, cache_dir: &Path, state_file_path: &Path) -> Preheat {
        let blob_ids = HashMap::from([(1, BLOB_IDS[0]), (2, BLOB_IDS[1])]);
        let blob_caches = Arc::new(
            BlobCaches::new(
                blob_ids.clone(),
                backend,
                Some(cache_dir),
                None,
                CacheOptions::default(),
            )
            .unwrap(),
        );
        let blob_indexes = vec![1, 2];
        let blob_prefetcher = BlobPrefetcher::new(
            blob_caches.clone(),
            blob_indexes.clone(),
            1,
            1,
            PrefetchScope::All,
            Duration::from_secs(5),
        );
        Preheat {
            blob_caches,
            blob_prefetcher,
            blob_indexes,
            blob_ids,
            state_file_path: state_file_path.to_path_buf(),
        }
    }

    fn read_progress(state_file_path: &Path) -> Option<Progress> {
        match fs::read(state_file_path) {
            Ok(content) => Some(serde_json::from_slice(&content).unwrap()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => panic!("{err}"),
        }
    }

    fn wait_for_progress(
        state_file_path: &Path,
        condition: impl Fn(&Progress) -> bool,
    ) -> Progress {
        let deadline = Instant::now() + UPDATE_STATE_INTERVAL * 2;
        loop {
            if let Some(progress) = read_progress(state_file_path).filter(&condition) {
                return progress;
            }

            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn run_downloads_every_blob_and_reports_success() {
        let dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let backend = backend();

        preheat(backend.clone(), cache_dir.path(), &state_file)
            .run()
            .unwrap();

        let progress = read_progress(&state_file).unwrap();
        assert_eq!(
            progress,
            Progress {
                state: State::Succeeded,
                blobs: BLOB_IDS
                    .iter()
                    .map(|blob_id| Blob {
                        digest: format!("sha256:{}", hex::encode(blob_id)),
                        content_length: CONTENT_LENGTH / 2,
                        finished_content_length: CONTENT_LENGTH / 2,
                        is_finished: true,
                    })
                    .collect(),
                description: String::new(),
                updated_at: progress.updated_at,
            }
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert!(!backend.reads().is_empty());
    }

    #[test]
    fn run_reads_nothing_when_the_blobs_are_cached() {
        let dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        preheat(backend(), cache_dir.path(), &state_file)
            .run()
            .unwrap();
        let backend = backend();
        backend.inject(FaultRule::read(Fault::Error(io::ErrorKind::Other)));

        preheat(backend.clone(), cache_dir.path(), &state_file)
            .run()
            .unwrap();

        let progress = read_progress(&state_file).unwrap();
        assert_eq!(progress.state, State::Succeeded);
        assert_eq!(progress.finished_blob_count(), 2);
        assert_eq!(progress.content_length(), CONTENT_LENGTH);
        assert!(progress
            .blobs
            .iter()
            .all(|blob| blob.finished_content_length == blob.content_length));
        assert!(backend.reads().is_empty());
    }

    #[test]
    fn run_stops_at_the_first_blob_that_fails() {
        let test_cases: Vec<(FaultRule, fn(&Progress, &FaultBackend))> = vec![
            (
                FaultRule::read(Fault::Error(io::ErrorKind::Other)).on_blob(BLOB_IDS[0]),
                |progress, backend| {
                    assert!(progress
                        .description
                        .starts_with(&format!("blob sha256:{}: ", hex::encode(BLOB_IDS[0]))));
                    assert_eq!(progress.content_length(), CONTENT_LENGTH);
                    assert!(backend
                        .reads()
                        .iter()
                        .all(|read| read.blob_id == BLOB_IDS[0]));
                },
            ),
            (
                FaultRule::metadata(Fault::Error(io::ErrorKind::Other)).on_blob(BLOB_IDS[0]),
                |progress, backend| {
                    assert!(progress
                        .description
                        .starts_with(&format!("blob sha256:{}: ", hex::encode(BLOB_IDS[0]))));
                    assert_eq!(progress.content_length(), CONTENT_LENGTH / 2);
                    assert!(backend.reads().is_empty());
                },
            ),
        ];

        for (rule, assert_fn) in test_cases {
            let dir = tempdir().unwrap();
            let cache_dir = tempdir().unwrap();
            let state_file = dir.path().join("state.json");
            let backend = backend();
            backend.inject(rule);

            let err = preheat(backend.clone(), cache_dir.path(), &state_file)
                .run()
                .unwrap_err();

            let progress = read_progress(&state_file).unwrap();
            assert!(matches!(err, Error::Backend(_)));
            assert_eq!(err.to_string(), progress.description);
            assert_eq!(progress.state, State::Failed);
            assert!(progress
                .blobs
                .iter()
                .all(|blob| blob.finished_content_length == 0));
            assert_eq!(
                progress
                    .blobs
                    .iter()
                    .map(|blob| (blob.digest.as_str(), blob.is_finished))
                    .collect::<Vec<_>>(),
                vec![
                    (
                        format!("sha256:{}", hex::encode(BLOB_IDS[0])).as_str(),
                        false
                    ),
                    (
                        format!("sha256:{}", hex::encode(BLOB_IDS[1])).as_str(),
                        false
                    ),
                ]
            );
            assert!(progress.description.contains("injected backend fault"));
            assert_fn(&progress, &backend);
        }
    }

    #[test]
    fn run_stops_the_blobs_in_flight_at_the_first_failure() {
        let dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let backend = backend();
        backend.inject(FaultRule::read(Fault::Error(io::ErrorKind::Other)).on_blob(BLOB_IDS[0]));
        let owner = BlobCaches::new(
            HashMap::from([(2, BLOB_IDS[1])]),
            backend.clone(),
            Some(cache_dir.path()),
            None,
            CacheOptions::default(),
        )
        .unwrap();
        let _prefetch_lock = owner
            .cache(2, ReadKind::Prefetch)
            .unwrap()
            .prefetch_lock(Duration::ZERO, &AtomicBool::new(false))
            .unwrap();
        let mut preheat = preheat(backend, cache_dir.path(), &state_file);
        preheat.blob_prefetcher = BlobPrefetcher::new(
            preheat.blob_caches.clone(),
            preheat.blob_indexes.clone(),
            2,
            1,
            PrefetchScope::All,
            Duration::from_secs(10),
        );

        let start = Instant::now();
        let err = preheat.run().unwrap_err();

        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(
            err.to_string(),
            read_progress(&state_file).unwrap().description
        );
        assert!(err
            .to_string()
            .starts_with(&format!("blob sha256:{}: ", hex::encode(BLOB_IDS[0]))));
    }

    #[test]
    fn run_replaces_the_state_file_while_it_waits_for_the_backend() {
        let dir = tempdir().unwrap();
        let cache_dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let backend = backend();
        let delay = Fault::Delay(UPDATE_STATE_INTERVAL + Duration::from_secs(1));
        backend.inject(FaultRule::read(delay).times(1));
        let preheat = preheat(backend, cache_dir.path(), &state_file);
        let handle = thread::spawn(move || preheat.run());

        let waiting = wait_for_progress(&state_file, |progress| progress.state == State::Running);
        let replaced = wait_for_progress(&state_file, |progress| {
            progress.updated_at > waiting.updated_at
        });
        handle.join().unwrap().unwrap();

        assert_eq!(replaced.state, State::Running);
        assert_eq!(replaced.content_length(), CONTENT_LENGTH);
        assert_eq!(replaced.finished_blob_count(), 0);
        assert_eq!(read_progress(&state_file).unwrap().state, State::Succeeded);
    }

    #[test]
    fn write_replaces_the_state_file_with_one_json_document() {
        let test_cases = vec![
            (State::Running, "running"),
            (State::Succeeded, "succeeded"),
            (State::Failed, "failed"),
        ];

        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        for (state, expected) in test_cases {
            let mut progress = Progress::new(vec![Blob::new("sha256:aa".to_string())]);
            progress.state = state;
            progress.blobs[0].content_length = 8192;
            progress.blobs[0].finished_content_length = 4096;
            progress.blobs[0].is_finished = true;
            progress.write(&state_file).unwrap();

            let document: serde_json::Value =
                serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
            let updated_at = document["updated_at"].as_str().unwrap();
            assert_eq!(
                document,
                serde_json::json!({
                    "state": expected,
                    "blobs": [{
                        "digest": "sha256:aa",
                        "content_length": 8192,
                        "finished_content_length": 4096,
                        "is_finished": true,
                    }],
                    "description": "",
                    "updated_at": updated_at,
                })
            );
            assert_eq!(
                humantime_serde::re::humantime::parse_rfc3339(updated_at).unwrap(),
                progress.updated_at
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn failed_progress_writes_a_preheat_that_never_started() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state.json");
        let err = Error::InvalidConfig("backend is missing".to_string())
            .context("failed to load /etc/nydus/config.yaml");

        Progress::failed(err.report()).write(&state_file).unwrap();

        let progress = read_progress(&state_file).unwrap();
        assert_eq!(
            progress,
            Progress {
                state: State::Failed,
                blobs: Vec::new(),
                description: "failed to load /etc/nydus/config.yaml: backend is missing"
                    .to_string(),
                updated_at: progress.updated_at,
            }
        );
    }
}
