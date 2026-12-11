use rolling_file::*;
use std::fs;
use std::io;
use std::path::PathBuf;
use tracing::{info, Level};
use tracing_appender::non_blocking::NonBlockingBuilder;
pub use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{
    filter::LevelFilter,
    fmt::{time::ChronoLocal, Layer},
    prelude::*,
    EnvFilter, Registry,
};

/// The limit of lines a log writer buffers, the default of 128k lines
/// pinning about 4 MiB per writer at startup.
const LOG_BUFFERED_LINES_LIMIT: usize = 1024;

/// The size a log file is rolled at, between two hourly rolls.
const LOG_FILE_MAX_SIZE: u64 = 10 * 1024 * 1024;

/// Initializes the tracing system for the service, which logs to both stdout
/// and files under `log_dir` rolled every hour and at 10 MiB.
pub fn init_tracing(
    name: &str,
    log_dir: PathBuf,
    log_level: Level,
    log_max_files: usize,
    console: bool,
) -> io::Result<Vec<WorkerGuard>> {
    // Setup file appender first, the one step that can fail.
    fs::create_dir_all(&log_dir).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "failed to create log directory {}: {err}",
                log_dir.display()
            ),
        )
    })?;
    let log_file = log_dir.join(name).with_extension("log");
    let rolling_appender = BasicRollingFileAppender::new(
        &log_file,
        RollingConditionBasic::new()
            .hourly()
            .max_size(LOG_FILE_MAX_SIZE),
        log_max_files,
    )
    .map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to open log file {}: {err}", log_file.display()),
        )
    })?;

    let mut guards = vec![];

    // Setup stdout layer.
    let (stdout_writer, stdout_guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(LOG_BUFFERED_LINES_LIMIT)
        .finish(std::io::stdout());
    guards.push(stdout_guard);

    // Initialize stdout layer.
    let stdout_filter = if console {
        LevelFilter::from_level(log_level)
    } else {
        LevelFilter::OFF
    };
    let stdout_logging_layer = Layer::new()
        .with_writer(stdout_writer)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .with_thread_names(false)
        .with_thread_ids(false)
        .with_timer(ChronoLocal::rfc_3339())
        .pretty()
        .with_filter(stdout_filter);

    // Setup file layer.
    let (rolling_writer, rolling_writer_guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(LOG_BUFFERED_LINES_LIMIT)
        .finish(rolling_appender);
    guards.push(rolling_writer_guard);

    let file_logging_layer = Layer::new()
        .with_writer(rolling_writer)
        .with_ansi(false)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .with_thread_names(false)
        .with_thread_ids(false)
        .with_timer(ChronoLocal::rfc_3339())
        .compact();

    // Setup env filter for log level.
    let env_filter = EnvFilter::from_default_env().add_directive(log_level.into());
    let subscriber = Registry::default()
        .with(env_filter)
        .with(file_logging_layer)
        .with(stdout_logging_layer);
    // try_init: a process only installs one global subscriber; tolerate an
    // existing one so repeated init calls (e.g. tests sharing a binary) work.
    let _ = subscriber.try_init();

    std::panic::set_hook(Box::new(tracing_panic::panic_hook));
    info!(
        "tracing initialized directory: {}, level: {}",
        log_dir.as_path().display(),
        log_level
    );

    Ok(guards)
}

/// Initializes the tracing system for a service run by systemd, which logs to
/// the systemd journal alone, with the level of an event as its priority and
/// `name` as its syslog identifier. The journal keeps and rotates the logs of
/// a service, refer to
/// https://www.freedesktop.org/software/systemd/man/latest/daemon.html.
///
/// It returns no guard, the journal layer writes an event when it is logged.
/// Returns `Unsupported` on non-Linux targets.
pub fn init_journald_tracing(name: &str, log_level: Level) -> io::Result<Vec<WorkerGuard>> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, log_level);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "systemd journal logging is only supported on Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    {
        // Setup journald layer, the one step that can fail.
        let journald_logging_layer = tracing_journald::layer()
            .map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("failed to connect to the systemd journal: {err}"),
                )
            })?
            .with_syslog_identifier(name.to_string());

        // Setup env filter for log level.
        let env_filter = EnvFilter::from_default_env().add_directive(log_level.into());
        let subscriber = Registry::default()
            .with(env_filter)
            .with(journald_logging_layer);
        // try_init: a process only installs one global subscriber; tolerate an
        // existing one so repeated init calls (e.g. tests sharing a binary) work.
        let _ = subscriber.try_init();

        std::panic::set_hook(Box::new(tracing_panic::panic_hook));
        info!("tracing initialized journald, level: {}", log_level);

        Ok(vec![])
    }
}

/// Initializes the tracing system for command line tools, which logs to
/// stderr and does not log to files. Diagnostics stay off stdout so command
/// payloads and reports (tar streams, tables) remain clean.
pub fn init_command_tracing(log_level: Level, console: bool) -> Vec<WorkerGuard> {
    let mut guards = vec![];

    // Setup console layer.
    let (console_writer, console_guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(LOG_BUFFERED_LINES_LIMIT)
        .finish(std::io::stderr());
    guards.push(console_guard);

    // Initialize console layer.
    let console_filter = if console {
        LevelFilter::from_level(log_level)
    } else {
        LevelFilter::OFF
    };
    let console_logging_layer = Layer::new()
        .with_writer(console_writer)
        .with_file(true)
        .with_line_number(true)
        .with_target(false)
        .with_thread_names(false)
        .with_thread_ids(false)
        .with_timer(ChronoLocal::rfc_3339())
        .pretty()
        .with_filter(console_filter);

    // Setup env filter for log level.
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::default().add_directive(log_level.into()));

    let subscriber = Registry::default()
        .with(env_filter)
        .with(console_logging_layer);
    // try_init: a process only installs one global subscriber; tolerate an
    // existing one so repeated init calls (e.g. tests sharing a binary) work.
    let _ = subscriber.try_init();

    std::panic::set_hook(Box::new(tracing_panic::panic_hook));

    guards
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn init_tracing_creates_log_dir_and_returns_guards() {
        let temp_dir = TempDir::new().expect("failed to create temp dir");
        let log_dir = temp_dir.path().join("logs");
        assert!(!log_dir.exists());

        let guards = init_tracing("test-service", log_dir.clone(), Level::INFO, 10, false).unwrap();
        assert!(log_dir.exists());
        assert!(log_dir.is_dir());
        assert!(!guards.is_empty());
        assert_eq!(guards.len(), 2);
    }

    #[test]
    fn init_tracing_fails_when_the_log_dir_cannot_be_created() {
        let temp_dir = TempDir::new().expect("failed to create temp dir");
        let file = temp_dir.path().join("file");
        fs::write(&file, b"").unwrap();

        let err = init_tracing("test-service", file.join("logs"), Level::INFO, 10, false)
            .err()
            .unwrap();

        assert!(err.to_string().contains("failed to create log directory"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn init_journald_tracing_returns_no_guards_or_fails_without_a_journal() {
        match init_journald_tracing("test-service", Level::INFO) {
            Ok(guards) => assert!(guards.is_empty()),
            Err(err) => assert!(err
                .to_string()
                .contains("failed to connect to the systemd journal")),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn init_journald_tracing_returns_unsupported_outside_linux() {
        let err = init_journald_tracing("test-service", Level::INFO).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
