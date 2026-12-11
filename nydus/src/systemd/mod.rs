//! systemd service notification for a daemon started as a `Type=notify`
//! unit: the sd_notify(3) datagram protocol and the sd_watchdog_enabled(3)
//! keep-alive, backed by `sd-notify`.

use nydus_error::Result;
use sd_notify::NotifyState;
use std::env;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::{info, warn};

/// Reports service state to the service manager that started the process.
///
/// Every state is sent via `sd_notify::notify`; without `NOTIFY_SOCKET` every
/// method is a no-op. A state that cannot be sent is logged and dropped so
/// reporting never fails the daemon.
#[derive(Clone, Copy, Debug, Default)]
pub struct Notifier {
    /// The interval between watchdog keep-alives, `None` when the watchdog is
    /// not enabled for this process.
    watchdog_interval: Option<Duration>,
}

/// Implements the service state notifications.
impl Notifier {
    /// Creates a notifier from the environment the service manager set up:
    /// `NOTIFY_SOCKET` for the socket, `WATCHDOG_USEC` and `WATCHDOG_PID` for
    /// the watchdog.
    pub fn from_env() -> Self {
        let watchdog_interval = env::var_os("NOTIFY_SOCKET")
            .and_then(|_| sd_notify::watchdog_enabled())
            .filter(|timeout| !timeout.is_zero())
            .map(|timeout| timeout / 2);
        Self { watchdog_interval }
    }

    /// Reports that the service finished starting up.
    pub fn ready(&self) {
        self.notify(NotifyState::Ready);
    }

    /// Reports that the service began shutting down.
    pub fn stopping(&self) {
        self.notify(NotifyState::Stopping);
    }

    /// Starts the watchdog keep-alive thread when the service manager enabled
    /// the watchdog for this process, and returns the guard that stops it.
    ///
    /// `WATCHDOG=1` is sent once before returning and then once per interval
    /// by a thread that shares nothing with the request path. The keep-alive
    /// therefore proves only that the process exists and its threads still
    /// get scheduled: a stopped, frozen or starved process misses it. It does
    /// not prove that requests make progress: a worker blocked in a read, a
    /// parked session or an unreachable backend never stops it. That is
    /// deliberate. The service manager answers a missed keep-alive by killing
    /// the daemon, and a session without crash recovery loses its mount to
    /// that kill, so a slow backend must not look like a hung process.
    ///
    /// # Errors
    ///
    /// Fails when the thread cannot be spawned. The service manager enforces
    /// the watchdog whether or not a thread keeps it alive, so the caller
    /// spawns it before there is a session to lose and treats the failure as
    /// a failed start.
    pub fn spawn_watchdog(&self) -> Result<Option<Watchdog>> {
        let Some(interval) = self.watchdog_interval else {
            return Ok(None);
        };

        self.notify(NotifyState::Watchdog);
        let stop = Arc::new(AtomicBool::new(false));
        let thread = thread::Builder::new()
            .name("nydus_watchdog".to_string())
            .spawn({
                let notifier = *self;
                let stop = stop.clone();
                move || loop {
                    thread::park_timeout(interval);
                    if stop.load(Ordering::Acquire) {
                        break;
                    }

                    notifier.notify(NotifyState::Watchdog);
                }
            })?;

        info!(
            "started the service watchdog keep-alive every {:?}",
            interval
        );
        Ok(Some(Watchdog {
            stop,
            thread: Some(thread),
        }))
    }

    /// Sends one state datagram, logging a failure instead of returning it.
    fn notify(&self, state: NotifyState<'_>) {
        if let Err(err) = sd_notify::notify(&[state.clone()]) {
            warn!("failed to notify the service manager of {}: {}", state, err);
        }
    }
}

/// The watchdog keep-alive thread, stopped and joined on drop.
pub struct Watchdog {
    /// The flag telling the thread to stop.
    stop: Arc<AtomicBool>,

    /// The handle of the thread, taken on drop.
    thread: Option<JoinHandle<()>>,
}

/// Implements the stop of the keep-alive thread.
impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            if thread.join().is_err() {
                warn!("watchdog thread panicked");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::env;
    use std::ffi::OsStr;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct NotifyEnvGuard {
        _lock: MutexGuard<'static, ()>,
    }

    impl NotifyEnvGuard {
        pub(crate) fn set(socket: Option<&OsStr>) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner());
            match socket {
                Some(path) => env::set_var("NOTIFY_SOCKET", path),
                None => env::remove_var("NOTIFY_SOCKET"),
            }
            env::remove_var("WATCHDOG_USEC");
            env::remove_var("WATCHDOG_PID");
            Self { _lock: lock }
        }
    }

    impl Drop for NotifyEnvGuard {
        fn drop(&mut self) {
            env::remove_var("NOTIFY_SOCKET");
            env::remove_var("WATCHDOG_USEC");
            env::remove_var("WATCHDOG_PID");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::NotifyEnvGuard;
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::path::Path;
    use std::process;
    use tempfile::tempdir;

    const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

    fn listen(
        dir: &Path,
        watchdog_interval: Option<Duration>,
    ) -> (NotifyEnvGuard, UnixDatagram, Notifier) {
        let path = dir.join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_read_timeout(Some(RECEIVE_TIMEOUT)).unwrap();
        let guard = NotifyEnvGuard::set(Some(path.as_os_str()));
        if let Some(interval) = watchdog_interval {
            env::set_var("WATCHDOG_USEC", (interval * 2).as_micros().to_string());
        }
        (guard, receiver, Notifier::from_env())
    }

    fn receive(receiver: &UnixDatagram) -> String {
        let mut buffer = [0; 64];
        let len = receiver.recv(&mut buffer).unwrap();
        String::from_utf8_lossy(&buffer[..len]).trim().to_owned()
    }

    #[test]
    fn notifier_without_a_socket_is_a_noop() {
        let _guard = NotifyEnvGuard::set(None);
        let notifier = Notifier::from_env();
        notifier.ready();
        notifier.stopping();
        assert!(notifier.spawn_watchdog().unwrap().is_none());
    }

    #[test]
    fn notifier_sends_each_state_as_one_datagram() {
        let test_cases = [
            (Notifier::ready as fn(&Notifier), "READY=1"),
            (Notifier::stopping as fn(&Notifier), "STOPPING=1"),
        ];

        for (notify, expected) in test_cases {
            let dir = tempdir().unwrap();
            let (_guard, receiver, notifier) = listen(dir.path(), None);
            notify(&notifier);
            assert_eq!(receive(&receiver), expected);
        }
    }

    #[test]
    fn notifier_survives_a_socket_nobody_listens_on() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("absent.sock");
        let _guard = NotifyEnvGuard::set(Some(path.as_os_str()));
        env::set_var("WATCHDOG_USEC", "20000");
        let notifier = Notifier::from_env();
        notifier.ready();
        notifier.stopping();
        drop(notifier.spawn_watchdog().unwrap().unwrap());
    }

    #[test]
    fn watchdog_is_disabled_without_an_interval() {
        let dir = tempdir().unwrap();
        let (_guard, _receiver, notifier) = listen(dir.path(), None);
        assert!(notifier.spawn_watchdog().unwrap().is_none());
    }

    #[test]
    fn watchdog_pings_every_interval() {
        let dir = tempdir().unwrap();
        let (_guard, receiver, notifier) = listen(dir.path(), Some(Duration::from_millis(10)));
        let _watchdog = notifier.spawn_watchdog().unwrap().unwrap();
        for _ in 0..3 {
            assert_eq!(receive(&receiver), "WATCHDOG=1");
        }
    }

    #[test]
    fn watchdog_stops_pinging_when_dropped() {
        let test_cases = vec![Duration::from_millis(10), Duration::from_secs(3600)];

        for interval in test_cases {
            let dir = tempdir().unwrap();
            let (_guard, receiver, notifier) = listen(dir.path(), Some(interval));
            let watchdog = notifier.spawn_watchdog().unwrap().unwrap();
            assert_eq!(receive(&receiver), "WATCHDOG=1");
            drop(watchdog);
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
    fn from_env_uses_half_watchdog_timeout_when_notify_socket_is_set() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let _guard = NotifyEnvGuard::set(Some(path.as_os_str()));
        env::set_var("WATCHDOG_USEC", "30000000");
        env::set_var("WATCHDOG_PID", process::id().to_string());

        let notifier = Notifier::from_env();
        assert_eq!(notifier.watchdog_interval, Some(Duration::from_secs(15)));

        env::set_var("WATCHDOG_USEC", "0");
        assert_eq!(Notifier::from_env().watchdog_interval, None);
    }
}
