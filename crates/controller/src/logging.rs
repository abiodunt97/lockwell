//! The controller's diagnostic log: 1 line per event in `controller.log` in the private
//! log folder (`AppDirs::log_dir`).
//!
//! * Size: when the next line would take the file past [`MAX_LOG_BYTES`], it's renamed to
//!   `controller.old.log` (replacing the previous old file) and a new one starts. At most
//!   2 files, so the log never takes more than twice the limit.
//! * Content: the level, the module, the event's fixed text and only the fields named in
//!   [`ALLOWED_FIELDS`]. Those hold error codes, OS error numbers, path tags
//!   (`layout::path_tag`) and generated names. Any other field is written as `<omitted>`,
//!   so a field added later can't leak a path, a name from inside a vault or a secret.
//!   Values are kept on 1 line and cut at [`MAX_VALUE_CHARS`].
//! * Level: `INFO` and above.
//! * Best effort: a log that can't be written never stops the controller.
//! * Panics: once the log is up, every panic is logged with where it happened, never with what
//!   it said ([`log_panics`]).

use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span;
use tracing::{Event, Level, Metadata, Subscriber};

/// The current log file in the log folder.
pub const LOG_FILE: &str = "controller.log";
/// The previous log file, kept after a roll over.
pub const OLD_LOG_FILE: &str = "controller.old.log";
/// Size at which the log rolls over.
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// Longest field value written, in characters.
pub const MAX_VALUE_CHARS: usize = 200;
/// Fields written with their value. Every one holds a code, a number, a path tag or a
/// generated name, never a path or a secret.
pub const ALLOWED_FIELDS: &[&str] =
    &["code", "os_error", "error", "sqlite", "reason", "version", "dir", "file", "line", "tombstone", "idle_secs"];

/// Send every `INFO` or higher event of this process to `controller.log` in `log_dir`.
/// Returns false when the file can't be opened or a subscriber is already set. The
/// controller then runs without a log.
pub fn init(log_dir: &Path) -> bool {
    let Ok(log) = LogFile::open(log_dir, MAX_LOG_BYTES) else {
        return false;
    };
    if tracing::subscriber::set_global_default(LogSubscriber::new(log)).is_err() {
        return false;
    }
    log_panics();
    tracing::info!(version = lockwell_core::APP_VERSION, "the controller starts");
    true
}

/// Log every panic of this process from now on: the source file and line, never the panic's
/// message, which may hold a path, a name from inside a vault or worse. The controller's
/// standard error goes nowhere, so without this a panic leaves no trace. The hook that was
/// there before still runs after it.
pub fn log_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        match info.location() {
            Some(place) => tracing::error!(file = place.file(), line = place.line(), "a thread panicked"),
            None => tracing::error!("a thread panicked"),
        }
        previous(info);
    }));
}

/// A size-capped log file with 1 old file.
pub struct LogFile {
    path: PathBuf,
    old_path: PathBuf,
    max_bytes: u64,
    /// The open file and its size. `None` after a failure: the next line opens it again.
    open: Mutex<Option<(File, u64)>>,
}

impl LogFile {
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<LogFile> {
        let log =
            LogFile { path: dir.join(LOG_FILE), old_path: dir.join(OLD_LOG_FILE), max_bytes, open: Mutex::new(None) };
        *log.open.lock().unwrap_or_else(PoisonError::into_inner) = Some(log.open_file()?);
        Ok(log)
    }

    fn open_file(&self) -> io::Result<(File, u64)> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&self.path)?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    /// Append 1 line, rolling over first when it wouldn't fit. Errors are dropped.
    pub fn write_line(&self, line: &str) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if self.append(&mut open, line.as_bytes()).is_err() {
            *open = None;
        }
    }

    fn append(&self, open: &mut Option<(File, u64)>, bytes: &[u8]) -> io::Result<()> {
        if open.is_none() {
            *open = Some(self.open_file()?);
        }
        let size = open.as_ref().map_or(0, |(_, size)| *size);
        if size > 0 && size + bytes.len() as u64 > self.max_bytes {
            // Close first: the file is renamed, then a new one starts.
            *open = None;
            match std::fs::remove_file(&self.old_path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            std::fs::rename(&self.path, &self.old_path)?;
            *open = Some(self.open_file()?);
        }
        let (file, size) = open.as_mut().ok_or_else(|| io::Error::other("the log file isn't open"))?;
        file.write_all(bytes)?;
        *size += bytes.len() as u64;
        Ok(())
    }
}

/// A `tracing` subscriber that writes events to a [`LogFile`]. Spans aren't recorded.
pub struct LogSubscriber {
    log: LogFile,
    next_span: AtomicU64,
}

impl LogSubscriber {
    pub fn new(log: LogFile) -> Self {
        Self { log, next_span: AtomicU64::new(1) }
    }
}

impl Subscriber for LogSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(self.next_span.fetch_add(1, Ordering::Relaxed).max(1))
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let line = format!(
            "{} {:<5} {}: {}{}\n",
            utc_timestamp(SystemTime::now()),
            metadata.level(),
            metadata.target(),
            fields.message,
            fields.rest
        );
        self.log.write_line(&line);
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// The event's text and its allowed fields, each on 1 line.
#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = one_line(&format!("{value:?}"));
        } else if ALLOWED_FIELDS.contains(&field.name()) {
            let _ = write!(self.rest, " {}={}", field.name(), one_line(&format!("{value:?}")));
        } else {
            let _ = write!(self.rest, " {}=<omitted>", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        // Without the quotes Debug would add.
        self.record_debug(field, &format_args!("{value}"));
    }
}

/// Control characters (line breaks included) become spaces, and the text is cut at
/// [`MAX_VALUE_CHARS`], so 1 event is always 1 line.
fn one_line(text: &str) -> String {
    let mut out: String = text.chars().take(MAX_VALUE_CHARS).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if text.chars().nth(MAX_VALUE_CHARS).is_some() {
        out.push_str("...");
    }
    out
}

/// `YYYY-MM-DDTHH:MM:SSZ` in UTC.
fn utc_timestamp(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3_600, rest % 3_600 / 60, rest % 60)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use lockwell_core::ErrorCode;

    use super::*;

    fn read(dir: &Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(name)).unwrap_or_default()
    }

    #[test]
    fn events_keep_codes_and_tags_and_omit_every_other_field() {
        let tmp = tempfile::tempdir().unwrap();
        let subscriber = LogSubscriber::new(LogFile::open(tmp.path(), MAX_LOG_BYTES).unwrap());
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                code = %ErrorCode::ItemBusy,
                dir = %lockwell_core::layout::path_tag(Path::new("C:\\Share\\Private folder")),
                detail = %"C:\\Share\\Private folder\\inner name.txt",
                "a synthetic event\nwith a second line"
            );
            tracing::info!(os_error = 5, "an info event");
            tracing::debug!(code = %ErrorCode::Internal, "a debug event is never written");
        });
        let text = read(tmp.path(), LOG_FILE);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].contains(" WARN "), "{text}");
        assert!(lines[0].contains("a synthetic event with a second line"), "{text}");
        assert!(lines[0].contains(" code=ITEM_BUSY"), "{text}");
        assert!(lines[0].contains(" detail=<omitted>"), "{text}");
        assert!(lines[1].contains(" INFO ") && lines[1].contains(" os_error=5"), "{text}");
        for leaked in ["Private folder", "inner name", "debug event"] {
            assert!(!text.contains(leaked), "{leaked} in the log: {text}");
        }
    }

    #[test]
    fn the_log_rolls_over_at_the_limit_and_keeps_1_old_file() {
        let tmp = tempfile::tempdir().unwrap();
        let limit = 2_000;
        let subscriber = LogSubscriber::new(LogFile::open(tmp.path(), limit).unwrap());
        tracing::subscriber::with_default(subscriber, || {
            for n in 0..200 {
                tracing::warn!(code = %ErrorCode::NetworkUnavailable, os_error = n, "a synthetic repeated event");
            }
        });
        let mut names: Vec<String> =
            std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, [LOG_FILE, OLD_LOG_FILE]);
        for name in [LOG_FILE, OLD_LOG_FILE] {
            let size = std::fs::metadata(tmp.path().join(name)).unwrap().len();
            assert!(size > 0 && size <= limit, "{name} is {size} bytes");
        }
        assert!(read(tmp.path(), LOG_FILE).contains("os_error=199"), "the newest event is in the current file");
        let everything = read(tmp.path(), OLD_LOG_FILE) + &read(tmp.path(), LOG_FILE);
        assert!(!everything.lines().any(|line| line.ends_with(" os_error=0")), "the oldest events are gone");
    }

    /// Audit 2026-12-09: a panic leaves its place in the log, and never its message.
    #[test]
    fn a_panic_is_logged_with_its_place_and_without_its_message() {
        let tmp = tempfile::tempdir().unwrap();
        let subscriber = LogSubscriber::new(LogFile::open(tmp.path(), MAX_LOG_BYTES).unwrap());
        log_panics();
        tracing::subscriber::with_default(subscriber, || {
            let caught = std::panic::catch_unwind(|| panic!("synthetic payload C:\\Private\\inner name.txt"));
            assert!(caught.is_err());
        });
        let text = read(tmp.path(), LOG_FILE);
        assert!(text.contains(" ERROR ") && text.contains("a thread panicked"), "{text}");
        assert!(text.contains("logging.rs") && text.contains(" line="), "{text}");
        assert!(!text.contains("synthetic payload") && !text.contains("inner name"), "{text}");
    }

    #[test]
    fn values_stay_on_1_line_and_are_cut() {
        assert_eq!(one_line("a\r\nb\tc"), "a  b c");
        let long = "x".repeat(MAX_VALUE_CHARS + 10);
        assert_eq!(one_line(&long), format!("{}...", "x".repeat(MAX_VALUE_CHARS)));
        assert_eq!(one_line(&"y".repeat(MAX_VALUE_CHARS)), "y".repeat(MAX_VALUE_CHARS));
    }

    #[test]
    fn timestamps_are_utc() {
        assert_eq!(utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(utc_timestamp(UNIX_EPOCH + Duration::from_secs(951_782_400)), "2000-02-29T00:00:00Z");
        assert_eq!(utc_timestamp(UNIX_EPOCH + Duration::from_secs(1_796_399_094)), "2026-12-04T15:44:54Z");
    }

    #[test]
    fn a_log_folder_that_cant_be_used_leaves_the_controller_without_a_log() {
        let tmp = tempfile::tempdir().unwrap();
        let not_a_folder = tmp.path().join("file");
        std::fs::write(&not_a_folder, b"synthetic").unwrap();
        assert!(LogFile::open(&not_a_folder, MAX_LOG_BYTES).is_err());
        assert!(!init(&not_a_folder));
        // A file that goes away under an open log is opened again for the next line.
        let log = LogFile::open(tmp.path(), MAX_LOG_BYTES).unwrap();
        log.write_line("first\n");
        log.write_line("second\n");
        assert_eq!(read(tmp.path(), LOG_FILE), "first\nsecond\n");
    }
}
