//! Service readiness and watchdog notifications over `sd_notify(3)`.
//!
//! Works with any supervisor listening on `NOTIFY_SOCKET`, such as
//! `nydus-snapshotter` (under both `systemd` and `cgroupfs`) or host `systemd`.
//!
//! ```text
//! env: NOTIFY_SOCKET=/run/nydus-snapshotter/nydusd/a1b2c3.../notify
//!      WATCHDOG_USEC=180000000 (180s timeout ──▶ 90s keep-alive interval)
//!
//! Client::from_env() ──▶ Option<Client>
//!   ├─ start()           ──▶ WATCHDOG=1 immediately, then every WATCHDOG_USEC / 2
//!   ├─ notify_ready()    ──▶ READY=1
//!   ├─ notify_stopping() ──▶ STOPPING=1
//!   └─ drop              ──▶ stop + join "nydus_watchdog" thread
//! ```

use std::env;
use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nydus_error::Result;
use sd_notify::NotifyState;
use tracing::{debug, info, warn};

/// Client for sending `sd_notify(3)` state transitions and watchdog
/// keep-alives to the service manager.
///
/// A state that cannot be sent is logged and dropped so reporting never fails
/// the daemon.
#[derive(Debug)]
pub struct Client {
    /// The `NOTIFY_SOCKET` path.
    socket_path: PathBuf,

    /// The interval between watchdog keep-alives, `None` when disabled.
    watchdog_interval: Option<Duration>,

    /// Whether the watchdog thread has been told to stop.
    stopped: Arc<AtomicBool>,

    /// The background watchdog thread, stopped and joined on drop.
    handle: Option<JoinHandle<()>>,
}

/// Implements sending `sd_notify(3)` states and watchdog keep-alives.
impl Client {
    /// Creates a client targeting `socket_path` with an optional watchdog
    /// keep-alive `watchdog_interval`.
    pub fn new(socket_path: PathBuf, watchdog_interval: Option<Duration>) -> Self {
        Self {
            socket_path,
            watchdog_interval: watchdog_interval.filter(|interval| !interval.is_zero()),
            stopped: Arc::new(AtomicBool::new(false)),
            handle: None,
        }
    }

    /// Creates a client from the environment the service manager set up:
    /// `NOTIFY_SOCKET` for the socket, `WATCHDOG_USEC` and `WATCHDOG_PID` for
    /// the watchdog. Returns `None` when `NOTIFY_SOCKET` is unset or empty.
    pub fn from_env() -> Option<Self> {
        let socket_path = env::var_os("NOTIFY_SOCKET")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)?;
        let watchdog_interval = sd_notify::watchdog_enabled().map(|timeout| timeout / 2);

        Some(Self::new(socket_path, watchdog_interval))
    }

    /// Starts the background watchdog keep-alive thread when enabled. The
    /// thread stops and joins when [`Client`] is dropped.
    ///
    /// ```text
    /// start() ──▶ WATCHDOG=1 ──▶ spawn "nydus_watchdog"
    ///                              └─ loop: park_timeout(interval) ──▶ WATCHDOG=1
    ///                                         └─ stopped ──▶ exit
    /// ```
    ///
    /// The thread shares nothing with the request path so a slow backend never
    /// triggers a watchdog kill; only a frozen or starved process misses pings.
    pub fn start(&mut self) -> Result<()> {
        let Some(interval) = self.watchdog_interval else {
            return Ok(());
        };

        Self::notify(&self.socket_path, NotifyState::Watchdog);
        let socket_path = self.socket_path.clone();
        let stopped = Arc::clone(&self.stopped);
        let handle = thread::Builder::new()
            .name("nydus_watchdog".to_string())
            .spawn(move || loop {
                thread::park_timeout(interval);
                if stopped.load(Ordering::Acquire) {
                    break;
                }

                Self::notify(&socket_path, NotifyState::Watchdog);
            })?;

        info!("started the service watchdog keep-alive every {interval:?}");
        self.handle = Some(handle);

        Ok(())
    }

    /// Reports that the service finished starting up (`READY=1`).
    pub fn notify_ready(&self) {
        Self::notify(&self.socket_path, NotifyState::Ready);
    }

    /// Reports that the service began shutting down (`STOPPING=1`).
    pub fn notify_stopping(&self) {
        Self::notify(&self.socket_path, NotifyState::Stopping);
    }

    /// Sends one state datagram, logging a failure instead of returning it.
    fn notify(socket_path: &Path, state: NotifyState<'_>) {
        let payload = format!("{state}\n");
        let result = UnixDatagram::unbound()
            .and_then(|socket| socket.send_to(payload.as_bytes(), socket_path));
        if let Err(err) = result {
            if matches!(state, NotifyState::Watchdog | NotifyState::Stopping)
                && matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                )
            {
                debug!("skipped {state} notification while listener is unavailable: {err}");
                return;
            }

            warn!("failed to notify the service manager of {state}: {err}");
        }
    }
}

/// Implements stopping and joining the watchdog keep-alive thread on drop.
impl Drop for Client {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            if handle.join().is_err() {
                warn!("watchdog thread panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn test_notify_states() {
        let test_cases = [
            (Client::notify_ready as fn(&Client), "READY=1"),
            (Client::notify_stopping as fn(&Client), "STOPPING=1"),
        ];

        for (notify, expected) in test_cases {
            let dir = tempdir().unwrap();
            let path = dir.path().join("notify.sock");
            let receiver = UnixDatagram::bind(&path).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let client = Client::new(path, None);
            notify(&client);

            let mut buffer = [0; 64];
            let len = receiver.recv(&mut buffer).unwrap();
            assert_eq!(String::from_utf8_lossy(&buffer[..len]).trim(), expected);
        }
    }

    #[test]
    fn test_survives_unavailable_socket() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("absent.sock");

        let mut client = Client::new(path, Some(Duration::from_millis(10)));
        client.notify_ready();
        client.notify_stopping();
        client.start().unwrap();
        assert!(client.handle.is_some());
    }

    #[test]
    fn test_watchdog_disabled_without_interval() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let _receiver = UnixDatagram::bind(&path).unwrap();

        let mut client = Client::new(path, None);
        client.start().unwrap();
        assert!(client.handle.is_none());
    }

    #[test]
    fn test_watchdog_heartbeats() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut client = Client::new(path, Some(Duration::from_millis(10)));
        client.start().unwrap();
        for _ in 0..3 {
            let mut buffer = [0; 64];
            let len = receiver.recv(&mut buffer).unwrap();
            assert_eq!(String::from_utf8_lossy(&buffer[..len]).trim(), "WATCHDOG=1");
        }
    }

    #[test]
    fn test_watchdog_stops_on_drop() {
        for interval in [Duration::from_millis(10), Duration::from_secs(3600)] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("notify.sock");
            let receiver = UnixDatagram::bind(&path).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut client = Client::new(path, Some(interval));
            client.start().unwrap();

            let mut buffer = [0; 64];
            let len = receiver.recv(&mut buffer).unwrap();
            assert_eq!(String::from_utf8_lossy(&buffer[..len]).trim(), "WATCHDOG=1");

            drop(client);
            receiver.set_nonblocking(true).unwrap();
            while receiver.recv(&mut [0; 64]).is_ok() {}
            receiver.set_nonblocking(false).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            assert!(receiver.recv(&mut [0; 64]).is_err());
        }
    }

    #[test]
    fn test_from_env() {
        env::remove_var("NOTIFY_SOCKET");
        assert!(Client::from_env().is_none());

        let dir = tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        env::set_var("NOTIFY_SOCKET", &path);
        env::set_var("WATCHDOG_USEC", "30000000");
        env::set_var("WATCHDOG_PID", process::id().to_string());

        let client = Client::from_env().unwrap();
        assert_eq!(client.socket_path, path);
        assert_eq!(client.watchdog_interval, Some(Duration::from_secs(15)));

        env::set_var("WATCHDOG_USEC", "0");
        assert_eq!(Client::from_env().unwrap().watchdog_interval, None);

        env::remove_var("NOTIFY_SOCKET");
        env::remove_var("WATCHDOG_USEC");
        env::remove_var("WATCHDOG_PID");
    }
}
