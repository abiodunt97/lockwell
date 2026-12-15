//! Local SQLite catalogue (plan section 5.2).
//!
//! A cache of known items, recent operations and preferences. It's never authoritative:
//! the launcher and package on disk are. A missing, corrupt or unusable catalogue never
//! blocks opening a launcher. It's recreated (or replaced by a temporary in-memory one)
//! and the problem is logged. The settings then say so ([`SettingsProblem`]) and keep the
//! original until the user chooses again, so a lost setting never deletes one. It holds outer
//! locations, which are sensitive, so it lives in
//! the private per-user data folder, `secure_delete` is on, and it never holds passwords,
//! keys, names from inside a vault or mount handles.
//!
//! Schema changes are numbered migrations recorded in `schema_migrations`. A catalogue made
//! by a newer build isn't changed: this build then uses a temporary in-memory catalogue.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lockwell_core::{EngineVaultId, ErrorCode, ItemKind, LwError, LwResult, OperationId, PackageId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::protocol::{KnownItem, LockNotice, LongOperation, SettingsUpdate, SyncFolderPolicy};

/// Newest schema version this build knows.
pub const CATALOGUE_SCHEMA_VERSION: u32 = 1;
/// Operation rows kept. Older ones are pruned.
pub const MAX_OPERATION_ROWS: i64 = 500;
/// How long 1 look for known items whose launcher is gone may take
/// ([`Catalogue::prune_gone_launchers`]). The list waits for it. Launchers not looked at by
/// then are kept until the next look.
pub const PRUNE_BUDGET: Duration = Duration::from_secs(3);

const KEY_LOCK_ON_SESSION_LOCK: &str = "lock_on_session_lock";
const KEY_KEEP_ORIGINAL: &str = "keep_original";
const KEY_SYNC_FOLDERS: &str = "sync_folders";
const KEY_TOUCH_ID_UNLOCK: &str = "touch_id_unlock";
/// Present while the saved settings aren't known ([`SettingsProblem`]): the catalogue was
/// damaged and made again, or only a temporary one in memory could be opened. Its value is the
/// problem's name. Removed when the user saves keep-original again after a recreation.
const KEY_SETTINGS_PROBLEM: &str = "settings_problem";
/// Prefix of the keys that remember an item's last read-only or editing choice in a sync
/// folder ([`Catalogue::sync_choice`]), followed by the package ID.
const KEY_SYNC_CHOICE_PREFIX: &str = "sync_edit.";
/// Prefix of the keys that record a one-time notice as shown ([`Catalogue::first_time`]).
const KEY_SHOWN_PREFIX: &str = "shown.";
/// Prefix of the keys that keep the notice of a lock nobody asked for until the user
/// dismisses it ([`Catalogue::record_lock_notice`]), followed by the package ID.
const KEY_LOCK_NOTICE_PREFIX: &str = "lock_notice.";
/// Prefix of the keys that hold, for each item unlocked right now, the notice the user gets if
/// Lockwell never locks it ([`Catalogue::note_open`]), followed by the package ID.
const KEY_OPEN_ITEM_PREFIX: &str = "open_item.";
/// Set once a driver that can show unlocked files was found ([`Catalogue::mounts_worked`]).
const KEY_MOUNTS_WORKED: &str = "mounts_worked";
/// Longest message 1 lock notice keeps. Later messages for the same item are dropped past it.
pub const MAX_LOCK_NOTICE_CHARS: usize = 2000;
/// Most lock notices kept. The oldest goes first.
pub const MAX_LOCK_NOTICES: usize = 50;

/// Numbered migrations. Never edit one that shipped. Add a new one instead.
/// `known_items.idle_timeout_secs` is left from the idle timer that older builds had. It's
/// never read or written now.
const MIGRATIONS: &[(u32, &str)] = &[(
    1,
    "CREATE TABLE known_items (
        id INTEGER PRIMARY KEY,
        package_id TEXT NOT NULL,
        engine_vault_id TEXT,
        kind TEXT NOT NULL CHECK (kind IN ('directory', 'file')),
        launcher_path TEXT NOT NULL,
        display_name TEXT NOT NULL,
        last_seen_unix INTEGER NOT NULL,
        idle_timeout_secs INTEGER,
        UNIQUE (package_id, launcher_path)
    );
    CREATE TABLE operations (
        operation_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        package_id TEXT,
        journal_operation_id TEXT,
        phase TEXT NOT NULL,
        started_at_unix INTEGER NOT NULL,
        updated_at_unix INTEGER NOT NULL,
        error_code TEXT,
        schema_version INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE preferences (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );",
)];

const TABLES: [&str; 3] = ["known_items", "operations", "preferences"];

/// Global preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub lock_on_session_lock: bool,
    /// Keep the unencrypted original after a lock instead of deleting it once the encrypted
    /// copy is verified. Off by default (ADR-010). The dialogs pre-select from it and the CLI
    /// follows it when no flag is given. The item isn't protected while a kept original exists.
    pub keep_original: bool,
    /// How items in sync folders are unlocked. Read-only by default.
    pub sync_folders: SyncFolderPolicy,
    /// Let the macOS desktop app keep an item's password sealed for Touch ID, when the user
    /// asks for it per item (ADR-005). Off by default.
    pub touch_id_unlock: bool,
    /// Why the saved settings aren't known, if they aren't. Keep-original is then on until
    /// the user saves it again, so a lost setting never makes protecting delete an original.
    pub problem: Option<SettingsProblem>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lock_on_session_lock: true,
            keep_original: false,
            sync_folders: SyncFolderPolicy::ReadOnly,
            touch_id_unlock: false,
            problem: None,
        }
    }
}

/// Why the settings a user saved aren't known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsProblem {
    /// The catalogue was damaged and made again, so every saved setting is gone. Stays until
    /// the user saves keep-original again.
    Recreated,
    /// The catalogue can't be opened (it was made by a newer Lockwell, or it can't be read or
    /// written), so a temporary one in memory is used until the controller stops.
    Unavailable,
}

impl SettingsProblem {
    fn as_str(self) -> &'static str {
        match self {
            SettingsProblem::Recreated => "recreated",
            SettingsProblem::Unavailable => "unavailable",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "recreated" => Some(SettingsProblem::Recreated),
            "unavailable" => Some(SettingsProblem::Unavailable),
            _ => None,
        }
    }

    /// What the settings page and the CLI tell the user.
    pub fn message(self) -> &'static str {
        match self {
            SettingsProblem::Recreated => {
                "Lockwell's settings were lost: its local catalogue was damaged and had to be made again. Until you \
                 save Keep the original again, it's on, so protecting never deletes an original."
            }
            SettingsProblem::Unavailable => {
                "Lockwell can't open its local catalogue (it may be from a newer version of Lockwell, or it can't \
                 be read), so your settings aren't available and changes last only until Lockwell stops. Keep the \
                 original is on unless you turn it off."
            }
        }
    }
}

/// What the controller learned about an item.
#[derive(Debug, Clone, Copy)]
pub struct ItemRecord<'a> {
    pub package_id: PackageId,
    pub engine_vault_id: Option<EngineVaultId>,
    pub kind: ItemKind,
    pub launcher: &'a Path,
    pub display_name: &'a str,
}

/// How an operation ended, for its row.
#[derive(Debug, Clone, Copy)]
pub struct OperationEnd<'a> {
    pub phase: &'a str,
    pub package_id: Option<PackageId>,
    pub journal_operation_id: Option<OperationId>,
    pub error: Option<ErrorCode>,
}

/// A row of the `operations` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRow {
    pub operation_id: OperationId,
    pub kind: String,
    pub package_id: Option<PackageId>,
    pub journal_operation_id: Option<OperationId>,
    pub phase: String,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    pub error_code: Option<String>,
}

enum OpenProblem {
    /// Not a database, damaged, or missing tables: delete and recreate.
    Corrupt(String),
    /// Made by a newer build: leave the file alone.
    Newer(u32),
    /// Anything else (permissions, disk): leave the file alone.
    Other(String),
}

/// The catalogue. Every method is synchronous and quick, call it from blocking context.
pub struct Catalogue {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
    persistent: Mutex<bool>,
    /// A look for gone launchers is running, perhaps stuck on a share that doesn't answer.
    pruning: Arc<AtomicBool>,
}

impl std::fmt::Debug for Catalogue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalogue").field("persistent", &self.is_persistent()).finish()
    }
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn sql_code(e: &rusqlite::Error) -> String {
    match e.sqlite_error_code() {
        Some(code) => format!("{code:?}"),
        None => "non-sqlite error".to_owned(),
    }
}

fn is_corruption(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt) | Some(rusqlite::ErrorCode::NotADatabase)
    )
}

fn db_error(context: &str, e: &rusqlite::Error) -> LwError {
    LwError::internal(format!("catalogue {context} failed ({})", sql_code(e)))
}

impl Catalogue {
    /// Open or create the catalogue at `path` (normally `AppDirs::catalogue_path`). The
    /// parent folder is created private. Never fails: an unreadable file is deleted and
    /// recreated, and if that isn't possible a temporary in-memory catalogue is used.
    /// Either way the problem is logged.
    pub fn open(path: &Path) -> Catalogue {
        let conn = match open_file(path) {
            Ok(conn) => Some(conn),
            Err(OpenProblem::Corrupt(reason)) => {
                tracing::warn!(reason = %reason, "the catalogue was unreadable and is recreated (it's only a cache)");
                remove_db_files(path);
                match open_file(path) {
                    Ok(conn) => {
                        mark_settings_problem(&conn, SettingsProblem::Recreated);
                        Some(conn)
                    }
                    Err(problem) => {
                        log_problem(&problem);
                        None
                    }
                }
            }
            Err(problem) => {
                log_problem(&problem);
                None
            }
        };
        match conn {
            Some(conn) => Self::with_connection(conn, Some(path.to_path_buf()), true),
            None => {
                tracing::warn!("using a temporary in-memory catalogue until the controller restarts");
                let catalogue = Self::memory_with_path(Some(path.to_path_buf()));
                mark_settings_problem(&catalogue.lock(), SettingsProblem::Unavailable);
                catalogue
            }
        }
    }

    /// A catalogue that lives only in memory.
    pub fn open_in_memory() -> Catalogue {
        Self::memory_with_path(None)
    }

    fn memory_with_path(path: Option<PathBuf>) -> Catalogue {
        let conn = open_memory().expect("an in-memory SQLite database can always be created");
        Self::with_connection(conn, path, false)
    }

    fn with_connection(conn: Connection, path: Option<PathBuf>, persistent: bool) -> Catalogue {
        Catalogue {
            conn: Mutex::new(conn),
            path,
            persistent: Mutex::new(persistent),
            pruning: Arc::new(AtomicBool::new(false)),
        }
    }

    /// True when the catalogue is stored on disk.
    pub fn is_persistent(&self) -> bool {
        *self.persistent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f`. If the file turns out to be damaged, recreate it once and run `f` again.
    fn with_conn<T>(&self, context: &str, f: impl Fn(&Connection) -> rusqlite::Result<T>) -> LwResult<T> {
        let mut conn = self.lock();
        match f(&conn) {
            Ok(v) => Ok(v),
            Err(e) if is_corruption(&e) && self.is_persistent() => {
                tracing::warn!(sqlite = %sql_code(&e), "the catalogue became unreadable and is recreated");
                self.reset_locked(&mut conn);
                f(&conn).map_err(|e| db_error(context, &e))
            }
            Err(e) => Err(db_error(context, &e)),
        }
    }

    /// Replace a damaged file with a fresh one (or memory). Caller holds the lock.
    fn reset_locked(&self, conn: &mut Connection) {
        // Close the file before deleting it.
        *conn = open_memory().expect("an in-memory SQLite database can always be created");
        let Some(path) = &self.path else { return };
        remove_db_files(path);
        match open_file(path) {
            Ok(fresh) => {
                mark_settings_problem(&fresh, SettingsProblem::Recreated);
                *conn = fresh;
            }
            Err(problem) => {
                log_problem(&problem);
                mark_settings_problem(conn, SettingsProblem::Unavailable);
                *self.persistent.lock().unwrap_or_else(PoisonError::into_inner) = false;
            }
        }
    }

    /// Highest applied migration.
    pub fn schema_version(&self) -> LwResult<u32> {
        self.with_conn("version read", current_version)
    }

    /// Insert or refresh an item. Rows are keyed by package ID plus launcher path, so
    /// copies and aliases of a package stay separate. A missing vault ID keeps the known one.
    pub fn note_item(&self, item: &ItemRecord<'_>) -> LwResult<()> {
        let Some(launcher) = item.launcher.to_str() else {
            tracing::warn!("a launcher path isn't valid Unicode, it isn't recorded in the catalogue");
            return Ok(());
        };
        let vault = item.engine_vault_id.map(|v| v.to_canonical());
        let now = now_unix();
        self.with_conn("item update", |c| {
            c.execute(
                "INSERT INTO known_items (package_id, engine_vault_id, kind, launcher_path, display_name, last_seen_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (package_id, launcher_path) DO UPDATE SET
                    engine_vault_id = COALESCE(excluded.engine_vault_id, known_items.engine_vault_id),
                    kind = excluded.kind,
                    display_name = excluded.display_name,
                    last_seen_unix = excluded.last_seen_unix",
                params![item.package_id.to_canonical(), vault, item.kind.as_str(), launcher, item.display_name, now],
            )
            .map(|_| ())
        })
    }

    /// Known items, most recently seen first. Rows that don't parse are skipped and logged.
    pub fn list_items(&self) -> LwResult<Vec<KnownItem>> {
        type Row = (String, Option<String>, String, String, String, i64);
        let rows: Vec<Row> = self.with_conn("item list", |c| {
            let mut stmt = c.prepare(
                "SELECT package_id, engine_vault_id, kind, launcher_path, display_name, last_seen_unix
                 FROM known_items ORDER BY last_seen_unix DESC, id DESC",
            )?;
            let mapped =
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?;
            mapped.collect()
        })?;
        let mut items = Vec::with_capacity(rows.len());
        for (package, vault, kind, launcher, display_name, seen) in rows {
            let parsed = (|| {
                Some(KnownItem {
                    package_id: PackageId::parse(&package).ok()?,
                    engine_vault_id: match vault {
                        Some(v) => Some(EngineVaultId::parse(&v).ok()?),
                        None => None,
                    },
                    kind: parse_kind(&kind)?,
                    launcher: PathBuf::from(launcher),
                    display_name,
                    last_seen_unix: u64::try_from(seen).unwrap_or(0),
                })
            })();
            match parsed {
                Some(item) => items.push(item),
                None => tracing::warn!("skipped a catalogue row that doesn't parse"),
            }
        }
        Ok(items)
    }

    /// Every launcher path in the known items, once each.
    pub fn launcher_paths(&self) -> LwResult<Vec<PathBuf>> {
        let rows: Vec<String> = self.with_conn("launcher list", |c| {
            let mut stmt = c.prepare("SELECT DISTINCT launcher_path FROM known_items")?;
            let mapped = stmt.query_map([], |r| r.get(0))?;
            mapped.collect()
        })?;
        Ok(rows.into_iter().map(PathBuf::from).collect())
    }

    /// Remove every row with one of these launcher paths. Returns the row count.
    pub fn forget_launchers(&self, launchers: &[PathBuf]) -> LwResult<usize> {
        let texts: Vec<&str> = launchers.iter().filter_map(|launcher| launcher.to_str()).collect();
        if texts.is_empty() {
            return Ok(0);
        }
        self.with_conn("item delete", |c| {
            let mut removed = 0;
            for text in &texts {
                removed += c.execute("DELETE FROM known_items WHERE launcher_path = ?1", params![text])?;
            }
            Ok(removed)
        })
    }

    /// Remove the known items whose launcher is surely gone ([`launcher_gone`]), so the list
    /// doesn't keep every launcher path ever used. Only for a request of the user (the list
    /// of known items), never in the background: reading a folder can make macOS ask the
    /// user for access (a removable volume, Documents, Desktop), which must never pop up at
    /// a moment the user didn't choose. Waits at most [`PRUNE_BUDGET`] for the folders to
    /// answer. Returns the row count.
    pub fn prune_gone_launchers(&self) -> usize {
        self.prune_with(launcher_gone, PRUNE_BUDGET)
    }

    /// Look at every launcher with `gone` on a thread of its own, for at most `budget`, and
    /// remove the rows of those found gone. The thread starts no new look after the budget,
    /// so only a look already waiting on a folder that doesn't answer outlives the request.
    /// While one does, no new pruning starts, so such threads never pile up.
    fn prune_with(&self, gone: fn(&Path) -> bool, budget: Duration) -> usize {
        if self.pruning.swap(true, Ordering::AcqRel) {
            return 0;
        }
        let launchers = match self.launcher_paths() {
            Ok(launchers) if !launchers.is_empty() => launchers,
            _ => {
                self.pruning.store(false, Ordering::Release);
                return 0;
            }
        };
        let (tx, rx) = mpsc::channel();
        let running = Arc::clone(&self.pruning);
        let deadline = Instant::now() + budget;
        let spawned = std::thread::Builder::new().name("lockwell-catalogue-prune".into()).spawn(move || {
            for launcher in launchers {
                if Instant::now() >= deadline {
                    break;
                }
                if gone(&launcher) && tx.send(launcher).is_err() {
                    break;
                }
            }
            running.store(false, Ordering::Release);
        });
        if spawned.is_err() {
            self.pruning.store(false, Ordering::Release);
            return 0;
        }
        let mut found = Vec::new();
        // Ends when the thread is done (disconnected) or the time is up.
        while let Ok(launcher) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            found.push(launcher);
        }
        match self.forget_launchers(&found) {
            Ok(removed) => removed,
            Err(error) => {
                tracing::warn!(code = %error.code, "couldn't remove known items whose launcher is gone");
                0
            }
        }
    }

    /// Remove every row of a package (after a verified delete). Returns the row count.
    pub fn forget_package(&self, package_id: PackageId) -> LwResult<usize> {
        self.with_conn("item delete", |c| {
            c.execute("DELETE FROM known_items WHERE package_id = ?1", params![package_id.to_canonical()])
        })
    }

    /// Record the start of a long operation and prune old rows.
    pub fn record_operation_started(
        &self,
        operation_id: OperationId,
        kind: LongOperation,
        package_id: Option<PackageId>,
    ) -> LwResult<()> {
        let now = now_unix();
        self.with_conn("operation insert", |c| {
            c.execute(
                "INSERT OR REPLACE INTO operations
                    (operation_id, kind, package_id, phase, started_at_unix, updated_at_unix)
                 VALUES (?1, ?2, ?3, 'running', ?4, ?4)",
                params![operation_id.to_canonical(), kind.as_str(), package_id.map(|p| p.to_canonical()), now],
            )?;
            c.execute(
                "DELETE FROM operations WHERE operation_id NOT IN
                    (SELECT operation_id FROM operations ORDER BY started_at_unix DESC, rowid DESC LIMIT ?1)",
                params![MAX_OPERATION_ROWS],
            )?;
            Ok(())
        })
    }

    /// Record how a long operation ended.
    pub fn record_operation_finished(&self, operation_id: OperationId, end: &OperationEnd<'_>) -> LwResult<()> {
        let now = now_unix();
        self.with_conn("operation update", |c| {
            c.execute(
                "UPDATE operations SET phase = ?2,
                    package_id = COALESCE(?3, package_id),
                    journal_operation_id = COALESCE(?4, journal_operation_id),
                    error_code = ?5, updated_at_unix = ?6
                 WHERE operation_id = ?1",
                params![
                    operation_id.to_canonical(),
                    end.phase,
                    end.package_id.map(|p| p.to_canonical()),
                    end.journal_operation_id.map(|p| p.to_canonical()),
                    end.error.map(|e| e.as_str()),
                    now
                ],
            )
            .map(|_| ())
        })
    }

    /// Record a stale claim that guided recovery cleared (plan 7.2: the clear is recorded).
    /// It's 1 step, so it's stored as an operation that is already complete, with the kind
    /// `clearStaleClaim`.
    pub fn record_claim_cleared(&self, package_id: PackageId) -> LwResult<()> {
        let now = now_unix();
        self.with_conn("claim clear record", |c| {
            c.execute(
                "INSERT INTO operations (operation_id, kind, package_id, phase, started_at_unix, updated_at_unix)
                 VALUES (?1, 'clearStaleClaim', ?2, 'complete', ?3, ?3)",
                params![OperationId::new_random().to_canonical(), package_id.to_canonical(), now],
            )?;
            c.execute(
                "DELETE FROM operations WHERE operation_id NOT IN
                    (SELECT operation_id FROM operations ORDER BY started_at_unix DESC, rowid DESC LIMIT ?1)",
                params![MAX_OPERATION_ROWS],
            )?;
            Ok(())
        })
    }

    /// Recent operations, newest first.
    pub fn list_operations(&self) -> LwResult<Vec<OperationRow>> {
        type Row = (String, String, Option<String>, Option<String>, String, i64, i64, Option<String>);
        let rows: Vec<Row> = self.with_conn("operation list", |c| {
            let mut stmt = c.prepare(
                "SELECT operation_id, kind, package_id, journal_operation_id, phase, started_at_unix, updated_at_unix,
                        error_code
                 FROM operations ORDER BY started_at_unix DESC, rowid DESC",
            )?;
            let mapped = stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
            })?;
            mapped.collect()
        })?;
        Ok(rows
            .into_iter()
            .filter_map(|(op, kind, package, journal, phase, started, updated, error)| {
                Some(OperationRow {
                    operation_id: OperationId::parse(&op).ok()?,
                    kind,
                    package_id: package.and_then(|p| PackageId::parse(&p).ok()),
                    journal_operation_id: journal.and_then(|j| OperationId::parse(&j).ok()),
                    phase,
                    started_at_unix: u64::try_from(started).unwrap_or(0),
                    updated_at_unix: u64::try_from(updated).unwrap_or(0),
                    error_code: error,
                })
            })
            .collect())
    }

    /// Current preferences. Defaults for anything missing or unreadable. Never fails.
    pub fn settings(&self) -> Settings {
        self.read_settings().unwrap_or_else(|e| {
            tracing::warn!(code = %e.code, "couldn't read preferences, defaults are used");
            Settings::default()
        })
    }

    /// Current preferences, for `getSettings`. Unlike [`Self::settings`], a read that fails
    /// is an error, so the CLI and the dialogs ask what to do with an original instead of
    /// deleting it by a default the user may have changed. A value that isn't valid (only a
    /// damaged file has one) still counts as missing, like everywhere in this cache.
    pub fn read_settings(&self) -> LwResult<Settings> {
        let rows: Vec<(String, String)> = self.with_conn("preference read", |c| {
            let mut stmt = c.prepare("SELECT key, value FROM preferences")?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            mapped.collect()
        })?;
        let mut settings = Settings::default();
        let switch = |value: &str| match value {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        // While the saved settings aren't known, the original is kept unless the user said
        // otherwise since (only a value saved after the problem is there).
        if let Some((_, value)) = rows.iter().find(|(key, _)| key == KEY_SETTINGS_PROBLEM) {
            settings.problem = Some(SettingsProblem::parse(value).unwrap_or(SettingsProblem::Recreated));
            settings.keep_original = true;
        }
        for (key, value) in rows {
            match key.as_str() {
                KEY_LOCK_ON_SESSION_LOCK => {
                    settings.lock_on_session_lock = switch(&value).unwrap_or(settings.lock_on_session_lock);
                }
                KEY_KEEP_ORIGINAL => settings.keep_original = switch(&value).unwrap_or(settings.keep_original),
                // An unknown value keeps the safe default, read-only.
                KEY_SYNC_FOLDERS => settings.sync_folders = SyncFolderPolicy::parse(&value).unwrap_or_default(),
                // Anything but "true" keeps it off.
                KEY_TOUCH_ID_UNLOCK => settings.touch_id_unlock = switch(&value).unwrap_or(false),
                // Anything else is ignored, like the idle timeout that older builds kept.
                _ => {}
            }
        }
        Ok(settings)
    }

    /// Change preferences. Fields left out keep their value.
    pub fn update_settings(&self, update: &SettingsUpdate) -> LwResult<Settings> {
        self.with_conn("preference update", |c| {
            let put = |key: &str, value: String| {
                c.execute(
                    "INSERT INTO preferences (key, value) VALUES (?1, ?2)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )
            };
            if let Some(lock) = update.lock_on_session_lock {
                put(KEY_LOCK_ON_SESSION_LOCK, lock.to_string())?;
            }
            if let Some(keep) = update.keep_original {
                put(KEY_KEEP_ORIGINAL, keep.to_string())?;
                // The user chose again what happens to originals. A temporary catalogue stays a
                // problem: nothing is saved past this controller.
                c.execute(
                    "DELETE FROM preferences WHERE key = ?1 AND value = ?2",
                    params![KEY_SETTINGS_PROBLEM, SettingsProblem::Recreated.as_str()],
                )?;
            }
            if let Some(policy) = update.sync_folders {
                put(KEY_SYNC_FOLDERS, policy.as_str().to_string())?;
            }
            if let Some(touch_id) = update.touch_id_unlock {
                put(KEY_TOUCH_ID_UNLOCK, touch_id.to_string())?;
            }
            Ok(())
        })?;
        self.read_settings()
    }

    /// The last choice made for the item `package_id` in a sync folder: true for editing,
    /// false for read-only, `None` when there was none (or it can't be read).
    pub fn sync_choice(&self, package_id: PackageId) -> Option<bool> {
        let key = format!("{KEY_SYNC_CHOICE_PREFIX}{package_id}");
        self.with_conn("sync choice read", |c| {
            c.query_row("SELECT value FROM preferences WHERE key = ?1", params![key], |r| r.get::<_, String>(0))
                .optional()
        })
        .ok()
        .flatten()
        .and_then(|value| match value.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
    }

    /// Remember the choice made for `package_id` in a sync folder. Best effort: a choice that
    /// isn't remembered only means the next dialog starts on read-only.
    pub fn set_sync_choice(&self, package_id: PackageId, edit: bool) {
        let key = format!("{KEY_SYNC_CHOICE_PREFIX}{package_id}");
        if let Err(error) = self.with_conn("sync choice write", |c| {
            c.execute(
                "INSERT INTO preferences (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, edit.to_string()],
            )
        }) {
            tracing::warn!(code = %error.code, "the choice for an item in a sync folder couldn't be remembered");
        }
    }

    /// True the first time it's asked for `notice` on this computer, false after that. A
    /// catalogue that can't be read or written answers false, so a notice is never repeated
    /// on every use because the catalogue is broken.
    pub fn first_time(&self, notice: &str) -> bool {
        let key = format!("{KEY_SHOWN_PREFIX}{notice}");
        self.with_conn("notice record", |c| {
            c.execute(
                "INSERT INTO preferences (key, value) VALUES (?1, 'true') ON CONFLICT (key) DO NOTHING",
                params![key],
            )
        })
        .is_ok_and(|inserted| inserted == 1)
    }

    /// Keep the notice of a lock nobody asked for until the user dismisses it. A notice for
    /// an item that already has one is added to it, up to [`MAX_LOCK_NOTICE_CHARS`], and the
    /// result gets a later `at_unix` than the one it joins, even within 1 second: a dismissal
    /// names the notice it showed by that time ([`Catalogue::dismiss_seen_lock_notice`]). A
    /// notice too long to add changes nothing the user reads, so the time stays. Best effort:
    /// a notice that can't be stored is logged.
    pub fn record_lock_notice(&self, notice: &LockNotice) {
        let key = format!("{KEY_LOCK_NOTICE_PREFIX}{}", notice.package_id);
        // Read, merge and write under 1 lock of the connection, so a dismissal can't come
        // between them.
        let stored = self.with_conn("lock notice write", |c| {
            let old: Option<String> =
                c.query_row("SELECT value FROM preferences WHERE key = ?1", params![key], |r| r.get(0)).optional()?;
            let mut merged = notice.clone();
            if let Some(old) = old.and_then(|value| serde_json::from_str::<LockNotice>(&value).ok()) {
                let joined = format!("{} {}", old.message, notice.message);
                if joined.chars().count() <= MAX_LOCK_NOTICE_CHARS {
                    merged.message = joined;
                    merged.at_unix = merged.at_unix.max(old.at_unix.saturating_add(1));
                } else {
                    merged.message = old.message;
                    merged.at_unix = old.at_unix;
                }
            }
            merged.message = merged.message.chars().take(MAX_LOCK_NOTICE_CHARS).collect();
            let Ok(value) = serde_json::to_string(&merged) else { return Ok(0) };
            c.execute(
                "INSERT INTO preferences (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
        });
        if let Err(error) = stored {
            tracing::warn!(code = %error.code, "the notice of an automatic lock couldn't be kept");
            return;
        }
        if let Ok(all) = self.lock_notices() {
            for old in all.iter().take(all.len().saturating_sub(MAX_LOCK_NOTICES)) {
                let _ = self.dismiss_lock_notice(old.package_id);
            }
        }
    }

    /// The kept lock notices, oldest first. A damaged one is skipped.
    pub fn lock_notices(&self) -> LwResult<Vec<LockNotice>> {
        let pattern = format!("{KEY_LOCK_NOTICE_PREFIX}%");
        let values: Vec<String> = self.with_conn("lock notice list", |c| {
            let mut stmt = c.prepare("SELECT value FROM preferences WHERE key LIKE ?1")?;
            let rows = stmt.query_map(params![pattern], |r| r.get::<_, String>(0))?;
            rows.collect()
        })?;
        let mut notices: Vec<LockNotice> =
            values.iter().filter_map(|value| serde_json::from_str::<LockNotice>(value).ok()).collect();
        notices.sort_by_key(|notice| notice.at_unix);
        Ok(notices)
    }

    /// Forget the lock notice of `package_id`. Nothing to forget is fine.
    pub fn dismiss_lock_notice(&self, package_id: PackageId) -> LwResult<()> {
        let key = format!("{KEY_LOCK_NOTICE_PREFIX}{package_id}");
        self.with_conn("lock notice dismiss", |c| c.execute("DELETE FROM preferences WHERE key = ?1", params![key]))
            .map(|_| ())
    }

    /// Forget the lock notice of `package_id` that the user saw: the one with `at_unix`. A
    /// notice that changed since (a later lock added to it) has a later time, so it stays
    /// until it's shown. True when a notice was forgotten. Nothing to forget is fine.
    pub fn dismiss_seen_lock_notice(&self, package_id: PackageId, at_unix: u64) -> LwResult<bool> {
        let key = format!("{KEY_LOCK_NOTICE_PREFIX}{package_id}");
        self.with_conn("lock notice dismiss", |c| {
            let value: Option<String> =
                c.query_row("SELECT value FROM preferences WHERE key = ?1", params![key], |r| r.get(0)).optional()?;
            let seen = value
                .and_then(|value| serde_json::from_str::<LockNotice>(&value).ok())
                .is_some_and(|notice| notice.at_unix == at_unix);
            if !seen {
                return Ok(false);
            }
            c.execute("DELETE FROM preferences WHERE key = ?1", params![key]).map(|removed| removed > 0)
        })
    }

    /// Keep what to tell the user about an item that was just unlocked, in case Lockwell never
    /// gets to lock it: the computer lost power or crashed, or Windows ended Lockwell at a
    /// shutdown before it was done. Best effort, as for every notice.
    pub fn note_open(&self, notice: &LockNotice) {
        let key = format!("{KEY_OPEN_ITEM_PREFIX}{}", notice.package_id);
        let Ok(value) = serde_json::to_string(notice) else { return };
        if let Err(error) = self.with_conn("open item write", |c| {
            c.execute(
                "INSERT INTO preferences (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
        }) {
            tracing::warn!(code = %error.code, "an unlocked item couldn't be noted for after a crash");
        }
    }

    /// The item was locked, or the user was told already: forget [`Catalogue::note_open`].
    pub fn forget_open(&self, package_id: PackageId) {
        let key = format!("{KEY_OPEN_ITEM_PREFIX}{package_id}");
        if let Err(error) =
            self.with_conn("open item delete", |c| c.execute("DELETE FROM preferences WHERE key = ?1", params![key]))
        {
            tracing::warn!(code = %error.code, "a locked item is still noted as unlocked");
        }
    }

    /// Turn what an earlier controller left with [`Catalogue::note_open`] into lock notices.
    /// Only for the controller that has the endpoint, before it unlocks anything: until then
    /// another one may still run with items unlocked. Returns how many there were.
    pub fn tell_left_open(&self) -> usize {
        let pattern = format!("{KEY_OPEN_ITEM_PREFIX}%");
        let left: Vec<LockNotice> = self
            .with_conn("open item list", |c| {
                let mut stmt = c.prepare("SELECT value FROM preferences WHERE key LIKE ?1")?;
                let rows = stmt.query_map(params![pattern], |r| r.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<String>>>()
            })
            .unwrap_or_default()
            .iter()
            .filter_map(|value| serde_json::from_str(value).ok())
            .collect();
        for notice in &left {
            self.record_lock_notice(notice);
            self.forget_open(notice.package_id);
        }
        left.len()
    }

    /// Whether unlocked items could be shown the last time that was tried on this computer.
    pub fn mounts_worked(&self) -> bool {
        self.with_conn("mount state read", |c| {
            c.query_row("SELECT 1 FROM preferences WHERE key = ?1", params![KEY_MOUNTS_WORKED], |_| Ok(())).optional()
        })
        .is_ok_and(|found| found.is_some())
    }

    /// Remember [`Catalogue::mounts_worked`]. Best effort: forgotten means checked again.
    pub fn set_mounts_worked(&self, worked: bool) {
        let _ = self.with_conn("mount state write", |c| {
            if worked {
                c.execute(
                    "INSERT INTO preferences (key, value) VALUES (?1, 'true') ON CONFLICT (key) DO NOTHING",
                    params![KEY_MOUNTS_WORKED],
                )
            } else {
                c.execute("DELETE FROM preferences WHERE key = ?1", params![KEY_MOUNTS_WORKED])
            }
        });
    }

    /// Delete the catalogue's location rows (known items, operations and lock notices). The
    /// other preferences stay.
    /// Never touches protected packages, launchers or journals.
    pub fn clear(&self) -> LwResult<()> {
        self.with_conn("clear", |c| {
            // Lock notices name a launcher, so they're location rows too. So are the notices
            // kept for items unlocked right now.
            if let Err(e) = c.execute_batch(
                "BEGIN; DELETE FROM known_items; DELETE FROM operations;
                 DELETE FROM preferences WHERE key LIKE 'lock_notice.%' OR key LIKE 'open_item.%'; COMMIT;",
            ) {
                // A batch stops at the failing statement. Without this the transaction
                // would stay open and swallow every later write on this connection.
                if !c.is_autocommit() {
                    let _ = c.execute_batch("ROLLBACK;");
                }
                return Err(e);
            }
            // secure_delete already overwrote the rows. VACUUM also drops the free pages.
            if let Err(e) = c.execute_batch("VACUUM;") {
                tracing::warn!(sqlite = %sql_code(&e), "couldn't compact the catalogue after clearing it");
            }
            Ok(())
        })
    }
}

#[cfg(test)]
impl Catalogue {
    /// Make every later write fail, like a read-only or full disk does.
    pub(crate) fn refuse_writes_for_tests(&self) {
        self.lock().execute_batch("PRAGMA query_only = 1;").unwrap();
    }
}

/// Record on `conn` that the saved settings aren't known ([`KEY_SETTINGS_PROBLEM`]). Best
/// effort: a catalogue that can't take the row can't hold settings either.
fn mark_settings_problem(conn: &Connection, problem: SettingsProblem) {
    tracing::warn!(problem = problem.as_str(), "the saved settings aren't known, so the original is kept by default");
    if let Err(e) = conn.execute(
        "INSERT INTO preferences (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![KEY_SETTINGS_PROBLEM, problem.as_str()],
    ) {
        tracing::warn!(sqlite = %sql_code(&e), "couldn't record that the settings were lost");
    }
}

fn log_problem(problem: &OpenProblem) {
    match problem {
        OpenProblem::Corrupt(reason) => tracing::warn!(reason = %reason, "the recreated catalogue is still unreadable"),
        OpenProblem::Newer(v) => {
            tracing::warn!(version = v, "the catalogue was made by a newer Lockwell and is left unchanged")
        }
        OpenProblem::Other(reason) => tracing::warn!(reason = %reason, "the catalogue can't be opened"),
    }
}

/// True when `launcher` is surely gone: its folder answers, isn't empty, and has no entry
/// of that name. Anything else keeps the item: a share that's offline or doesn't answer, a
/// folder that can't be read, or an empty folder, which may be a mount point with nothing
/// mounted on it.
pub fn launcher_gone(launcher: &Path) -> bool {
    let Some(folder) = launcher.parent().filter(|folder| !folder.as_os_str().is_empty()) else {
        return false;
    };
    let Ok(mut entries) = std::fs::read_dir(folder) else {
        return false;
    };
    if entries.next().is_none() {
        return false;
    }
    matches!(std::fs::symlink_metadata(launcher), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

fn parse_kind(text: &str) -> Option<ItemKind> {
    match text {
        "directory" => Some(ItemKind::Directory),
        "file" => Some(ItemKind::File),
        _ => None,
    }
}

fn configure(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(2))?;
    conn.pragma_update(None, "secure_delete", true)?;
    Ok(())
}

fn open_memory() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    configure(&conn)?;
    migrate(&conn).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(conn)
}

fn open_file(path: &Path) -> Result<Connection, OpenProblem> {
    let parent = path.parent().ok_or_else(|| OpenProblem::Other("the catalogue path has no parent".into()))?;
    lockwell_platform::ensure_private_dir(parent).map_err(|e| OpenProblem::Other(e.code.to_string()))?;
    match std::fs::symlink_metadata(path) {
        Ok(md) if !md.file_type().is_file() => {
            return Err(OpenProblem::Corrupt("the catalogue path isn't a regular file".into()));
        }
        _ => {}
    }
    let conn = Connection::open(path).map_err(|e| classify(&e))?;
    restrict_file(path);
    configure(&conn).map_err(|e| classify(&e))?;
    let check: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0)).map_err(|e| classify(&e))?;
    if check != "ok" {
        return Err(OpenProblem::Corrupt("integrity check failed".into()));
    }
    migrate(&conn)?;
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN (?1, ?2, ?3)",
            params![TABLES[0], TABLES[1], TABLES[2]],
            |r| r.get(0),
        )
        .map_err(|e| classify(&e))?;
    if tables != TABLES.len() as i64 {
        return Err(OpenProblem::Corrupt("tables are missing".into()));
    }
    Ok(conn)
}

fn classify(e: &rusqlite::Error) -> OpenProblem {
    if is_corruption(e) {
        OpenProblem::Corrupt(sql_code(e))
    } else {
        OpenProblem::Other(sql_code(e))
    }
}

#[cfg(unix)]
fn restrict_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        tracing::warn!(os_error = e.raw_os_error(), "couldn't restrict the catalogue file to the user");
    }
}

#[cfg(windows)]
fn restrict_file(_path: &Path) {
    // The file inherits the ACL of the private data folder under %LOCALAPPDATA%.
}

fn current_version(conn: &Connection) -> rusqlite::Result<u32> {
    let exists: Option<String> = conn
        .query_row("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'", [], |r| {
            r.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Ok(0);
    }
    let v: Option<i64> = conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0))?;
    Ok(v.and_then(|v| u32::try_from(v).ok()).unwrap_or(0))
}

fn migrate(conn: &Connection) -> Result<(), OpenProblem> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_unix INTEGER NOT NULL
        );",
    )
    .map_err(|e| classify(&e))?;
    let current = current_version(conn).map_err(|e| classify(&e))?;
    if current > CATALOGUE_SCHEMA_VERSION {
        return Err(OpenProblem::Newer(current));
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > current) {
        let batch = format!(
            "BEGIN; {sql} INSERT INTO schema_migrations (version, applied_at_unix) VALUES ({version}, {}); COMMIT;",
            now_unix()
        );
        if let Err(e) = conn.execute_batch(&batch) {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(classify(&e));
        }
    }
    Ok(())
}

fn remove_db_files(path: &Path) {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let p = path.with_file_name(format!("{name}{suffix}"));
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(os_error = e.raw_os_error(), "couldn't remove an unreadable catalogue file"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lock notices stay until dismissed, collect what later locks of the same item add, and
    /// go with the catalogue's other location rows.
    #[test]
    fn lock_notices_are_kept_merged_and_dismissed() {
        let catalogue = Catalogue::open_in_memory();
        let package_id = PackageId::new_random();
        let notice = |message: &str, at_unix: u64| LockNotice {
            package_id,
            launcher: PathBuf::from("/data/Personal.lwfolder"),
            display_name: "Personal".into(),
            message: message.into(),
            at_unix,
        };
        assert!(catalogue.lock_notices().unwrap().is_empty());
        catalogue.record_lock_notice(&notice("First.", 10));
        catalogue.record_lock_notice(&notice("Second.", 20));
        let other = LockNotice { package_id: PackageId::new_random(), at_unix: 5, ..notice("Other.", 5) };
        catalogue.record_lock_notice(&other);
        let notices = catalogue.lock_notices().unwrap();
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0], other, "oldest first");
        assert_eq!((notices[1].message.as_str(), notices[1].at_unix), ("First. Second.", 20));
        catalogue.record_lock_notice(&notice(&"x".repeat(MAX_LOCK_NOTICE_CHARS), 30));
        let kept = &catalogue.lock_notices().unwrap()[1];
        assert_eq!((kept.message.as_str(), kept.at_unix), ("First. Second.", 20), "too long to add");
        catalogue.dismiss_lock_notice(package_id).unwrap();
        catalogue.dismiss_lock_notice(package_id).unwrap();
        assert_eq!(catalogue.lock_notices().unwrap(), [other]);
        catalogue.clear().unwrap();
        assert!(catalogue.lock_notices().unwrap().is_empty(), "a notice names a launcher");
    }

    /// A window that showed a notice dismisses that notice only. One a later lock added to
    /// in the meantime, in the same second or after the clock went back, stays to be shown.
    /// Audit 2026-12-15, finding 5: what a controller that never got to lock its items leaves
    /// becomes a notice, and what it did lock doesn't.
    #[test]
    fn items_left_open_become_notices_once() {
        let catalogue = Catalogue::open_in_memory();
        let notice = |name: &str| LockNotice {
            package_id: PackageId::new_random(),
            launcher: format!("/x/{name}.lwfolder").into(),
            display_name: name.into(),
            message: format!("{name} was unlocked."),
            at_unix: 100,
        };
        let (locked, left) = (notice("Locked"), notice("Left"));
        catalogue.note_open(&locked);
        catalogue.note_open(&left);
        catalogue.forget_open(locked.package_id);
        assert!(catalogue.lock_notices().unwrap().is_empty(), "nothing to tell while it runs");
        assert_eq!(catalogue.tell_left_open(), 1);
        assert_eq!(catalogue.lock_notices().unwrap(), [left]);
        assert_eq!(catalogue.tell_left_open(), 0, "told once");
        catalogue.note_open(&locked);
        catalogue.clear().unwrap();
        assert_eq!(catalogue.tell_left_open(), 0, "cleared with the other rows that name a place");
    }

    #[test]
    fn only_the_lock_notice_that_was_seen_is_dismissed() {
        let catalogue = Catalogue::open_in_memory();
        let package_id = PackageId::new_random();
        let notice = |message: &str, at_unix: u64| LockNotice {
            package_id,
            launcher: PathBuf::from("/data/Personal.lwfolder"),
            display_name: "Personal".into(),
            message: message.into(),
            at_unix,
        };
        assert!(!catalogue.dismiss_seen_lock_notice(package_id, 100).unwrap(), "nothing to dismiss");
        catalogue.record_lock_notice(&notice("First.", 100));
        let seen = catalogue.lock_notices().unwrap().remove(0);
        assert_eq!(seen.at_unix, 100);
        // A second lock in the same second, before the user pressed OK on the first.
        catalogue.record_lock_notice(&notice("Second.", 100));
        let newer = catalogue.lock_notices().unwrap().remove(0);
        assert_eq!((newer.message.as_str(), newer.at_unix), ("First. Second.", 101));
        assert!(!catalogue.dismiss_seen_lock_notice(package_id, seen.at_unix).unwrap());
        assert_eq!(catalogue.lock_notices().unwrap(), std::slice::from_ref(&newer), "the unseen part stays");
        assert!(!catalogue.dismiss_seen_lock_notice(PackageId::new_random(), newer.at_unix).unwrap());
        // The clock went back before the next one: it's still later.
        catalogue.record_lock_notice(&notice("Third.", 50));
        let latest = catalogue.lock_notices().unwrap().remove(0);
        assert_eq!(latest.at_unix, 102);
        assert!(!catalogue.dismiss_seen_lock_notice(package_id, newer.at_unix).unwrap());
        assert!(catalogue.dismiss_seen_lock_notice(package_id, latest.at_unix).unwrap());
        assert!(catalogue.lock_notices().unwrap().is_empty());
    }

    fn temp() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("data").join("catalogue.sqlite3");
        (tmp, path)
    }

    fn item(launcher: &Path, package: PackageId) -> ItemRecord<'_> {
        ItemRecord {
            package_id: package,
            engine_vault_id: None,
            kind: ItemKind::Directory,
            launcher,
            display_name: "Personal",
        }
    }

    #[test]
    fn fresh_catalogue_is_migrated_with_defaults() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        assert!(cat.is_persistent());
        assert!(path.is_file(), "created inside the missing private folder");
        assert_eq!(cat.schema_version().unwrap(), CATALOGUE_SCHEMA_VERSION);
        assert_eq!(
            cat.settings(),
            Settings { lock_on_session_lock: true, keep_original: false, ..Settings::default() }
        );
        // The original is deleted after verification unless the user turns this on.
        assert!(!cat.read_settings().unwrap().keep_original);
        assert!(cat.list_items().unwrap().is_empty());
    }

    #[test]
    fn reopening_keeps_data_and_applies_migrations_once() {
        let (_tmp, path) = temp();
        let package = PackageId::new_random();
        let launcher = PathBuf::from("/share/Personal.lwfolder");
        {
            let cat = Catalogue::open(&path);
            cat.note_item(&item(&launcher, package)).unwrap();
        }
        let cat = Catalogue::open(&path);
        assert_eq!(cat.list_items().unwrap().len(), 1);
        let rows: i64 =
            cat.with_conn("t", |c| c.query_row("SELECT count(*) FROM schema_migrations", [], |r| r.get(0))).unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn a_launcher_is_gone_only_when_its_folder_answers_without_it() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Share");
        std::fs::create_dir(&folder).unwrap();
        let launcher = folder.join("Personal.lwfolder");
        assert!(!launcher_gone(&launcher), "an empty folder may be a mount point with nothing on it");
        std::fs::write(folder.join("other.txt"), b"x").unwrap();
        assert!(launcher_gone(&launcher));
        std::fs::write(&launcher, b"{}").unwrap();
        assert!(!launcher_gone(&launcher), "it's there");
        assert!(!launcher_gone(&tmp.path().join("Offline share").join("Personal.lwfolder")), "no folder");
        assert!(!launcher_gone(Path::new("Personal.lwfolder")), "no folder named");
    }

    #[test]
    fn known_items_whose_launcher_is_gone_are_pruned_and_others_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("Share");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("notes.txt"), b"synthetic").unwrap();
        let present = folder.join("Present.lwfolder");
        std::fs::write(&present, b"{}").unwrap();
        let gone = folder.join("Renamed away.lwfolder");
        let offline = tmp.path().join("Offline").join("Elsewhere.lwfolder");
        let cat = Catalogue::open_in_memory();
        for launcher in [&present, &gone, &offline] {
            cat.note_item(&item(launcher, PackageId::new_random())).unwrap();
        }
        // An alias of the same package at the gone path goes too.
        cat.note_item(&item(&gone, PackageId::new_random())).unwrap();
        assert_eq!(cat.prune_gone_launchers(), 2);
        let mut left: Vec<PathBuf> = cat.list_items().unwrap().into_iter().map(|item| item.launcher).collect();
        left.sort();
        let mut expected = vec![present.clone(), offline.clone()];
        expected.sort();
        assert_eq!(left, expected);
        // Every request looks again.
        std::fs::remove_file(&present).unwrap();
        assert_eq!(cat.prune_gone_launchers(), 1);
        assert_eq!(cat.prune_gone_launchers(), 0);
    }

    /// No folder is read after the budget, so nothing reaches storage (or makes macOS ask for
    /// access) once the request that asked for the list has its answer.
    #[test]
    fn no_folder_is_looked_at_after_the_budget() {
        static LOOKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn slow(_: &Path) -> bool {
            LOOKS.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            false
        }
        let cat = Catalogue::open_in_memory();
        for n in 0..20 {
            cat.note_item(&item(&PathBuf::from(format!("/share/Item {n}.lwfolder")), PackageId::new_random())).unwrap();
        }
        assert_eq!(cat.prune_with(slow, Duration::from_millis(250)), 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while cat.pruning.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the look never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
        let looks = LOOKS.load(Ordering::SeqCst);
        assert!((1..=4).contains(&looks), "{looks} folders looked at, only those started within the budget");
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(LOOKS.load(Ordering::SeqCst), looks, "nothing more is read afterwards");
    }

    #[test]
    fn a_folder_that_doesnt_answer_holds_back_neither_pruning_nor_later_ones() {
        fn stalled(_: &Path) -> bool {
            std::thread::sleep(Duration::from_millis(600));
            true
        }
        let cat = Catalogue::open_in_memory();
        cat.note_item(&item(Path::new("/share/Stalled.lwfolder"), PackageId::new_random())).unwrap();
        let started = Instant::now();
        assert_eq!(cat.prune_with(stalled, Duration::from_millis(50)), 0, "nothing removed without an answer");
        assert!(started.elapsed() < Duration::from_millis(500), "the budget bounds the wait");
        // The stuck look still runs, so no second thread starts.
        assert_eq!(cat.prune_with(stalled, Duration::from_millis(50)), 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while cat.pruning.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the stuck look never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cat.list_items().unwrap().len(), 1);
    }

    #[test]
    fn known_items_crud() {
        let cat = Catalogue::open_in_memory();
        assert!(!cat.is_persistent());
        let package = PackageId::new_random();
        let vault = EngineVaultId::new_random();
        let a = PathBuf::from("/share/Personal.lwfolder");
        let b = PathBuf::from("/share/Copy of Personal.lwfolder");
        cat.note_item(&ItemRecord { engine_vault_id: Some(vault), ..item(&a, package) }).unwrap();
        // A later sighting without the vault ID keeps it and updates the name.
        cat.note_item(&ItemRecord { display_name: "Renamed", ..item(&a, package) }).unwrap();
        // An alias of the same package is a separate row.
        cat.note_item(&item(&b, package)).unwrap();
        let other = PackageId::new_random();
        cat.note_item(&ItemRecord { kind: ItemKind::File, ..item(Path::new("/x/a.pdf.lwfile"), other) }).unwrap();

        let items = cat.list_items().unwrap();
        assert_eq!(items.len(), 3);
        let first = items.iter().find(|i| i.launcher == a).unwrap();
        assert_eq!(first.engine_vault_id, Some(vault));
        assert_eq!(first.display_name, "Renamed");
        assert_eq!(items.iter().find(|i| i.package_id == other).unwrap().kind, ItemKind::File);

        assert_eq!(cat.forget_package(package).unwrap(), 2);
        let items = cat.list_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].package_id, other);
    }

    /// A catalogue from a build with the idle timer still opens: its saved timeouts, global
    /// and per item, are ignored.
    #[test]
    fn idle_timeouts_from_older_builds_are_ignored() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        let package = PackageId::new_random();
        cat.note_item(&item(Path::new("/a.lwfolder"), package)).unwrap();
        cat.lock()
            .execute_batch(
                "INSERT INTO preferences (key, value) VALUES ('idle_timeout_secs', '120');
                 UPDATE known_items SET idle_timeout_secs = 600;",
            )
            .unwrap();
        drop(cat);
        let cat = Catalogue::open(&path);
        assert_eq!(cat.read_settings().unwrap(), Settings::default());
        let items = cat.list_items().unwrap();
        assert_eq!((items.len(), items[0].package_id), (1, package));
    }

    #[test]
    fn operation_rows() {
        let cat = Catalogue::open_in_memory();
        let op = OperationId::new_random();
        let journal = OperationId::new_random();
        let package = PackageId::new_random();
        cat.record_operation_started(op, LongOperation::Protect, None).unwrap();
        let rows = cat.list_operations().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].phase, "running");
        assert_eq!(rows[0].kind, "protect");
        cat.record_operation_finished(
            op,
            &OperationEnd {
                phase: "failed",
                package_id: Some(package),
                journal_operation_id: Some(journal),
                error: Some(ErrorCode::SourceChanged),
            },
        )
        .unwrap();
        let row = &cat.list_operations().unwrap()[0];
        assert_eq!(row.phase, "failed");
        assert_eq!(row.package_id, Some(package));
        assert_eq!(row.journal_operation_id, Some(journal));
        assert_eq!(row.error_code.as_deref(), Some("SOURCE_CHANGED"));
    }

    #[test]
    fn a_cleared_claim_is_recorded_as_a_complete_operation() {
        let cat = Catalogue::open_in_memory();
        let package = PackageId::new_random();
        cat.record_claim_cleared(package).unwrap();
        let rows = cat.list_operations().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].kind.as_str(), rows[0].phase.as_str()), ("clearStaleClaim", "complete"));
        assert_eq!(rows[0].package_id, Some(package));
        assert_eq!(rows[0].journal_operation_id, None);
    }

    #[test]
    fn operation_rows_are_pruned() {
        let cat = Catalogue::open_in_memory();
        for _ in 0..(MAX_OPERATION_ROWS + 5) {
            cat.record_operation_started(OperationId::new_random(), LongOperation::Recover, None).unwrap();
        }
        assert_eq!(cat.list_operations().unwrap().len() as i64, MAX_OPERATION_ROWS);
    }

    #[test]
    fn touch_id_unlock_is_kept_and_anything_odd_reads_as_off() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        assert!(!cat.settings().touch_id_unlock);
        let on = SettingsUpdate { touch_id_unlock: Some(true), ..Default::default() };
        assert!(cat.update_settings(&on).unwrap().touch_id_unlock);
        assert!(Catalogue::open(&path).settings().touch_id_unlock, "kept across restarts");
        cat.with_conn("test", |c| {
            c.execute("UPDATE preferences SET value = 'yes' WHERE key = ?1", [KEY_TOUCH_ID_UNLOCK])
        })
        .unwrap();
        assert!(!cat.settings().touch_id_unlock, "a damaged value counts as off");
    }

    #[test]
    fn settings_are_updated_and_kept() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        let s = cat
            .update_settings(&SettingsUpdate {
                lock_on_session_lock: Some(false),
                keep_original: None,
                sync_folders: None,
                touch_id_unlock: None,
            })
            .unwrap();
        assert_eq!(s, Settings { lock_on_session_lock: false, keep_original: false, ..Settings::default() });
        drop(cat);
        assert!(!Catalogue::open(&path).settings().lock_on_session_lock, "kept after a reopen");
        let cat = Catalogue::open(&path);
        let s =
            cat.update_settings(&SettingsUpdate { lock_on_session_lock: Some(true), ..Default::default() }).unwrap();
        assert_eq!(s, Settings { lock_on_session_lock: true, keep_original: false, ..Settings::default() });
    }

    #[test]
    fn a_notice_is_shown_once_per_computer() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        assert!(cat.first_time("some-notice"));
        assert!(!cat.first_time("some-notice"));
        assert!(cat.first_time("another-notice"));
        drop(cat);
        assert!(!Catalogue::open(&path).first_time("some-notice"), "remembered after a reopen");
        // Notices don't show up as settings.
        assert_eq!(Catalogue::open(&path).read_settings().unwrap(), Settings::default());
    }

    #[test]
    fn keep_original_is_stored_and_survives_a_reopen() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        let s = cat.update_settings(&SettingsUpdate { keep_original: Some(true), ..Default::default() }).unwrap();
        assert!(s.keep_original);
        assert!(s.lock_on_session_lock, "the other settings keep their value");
        drop(cat);
        let cat = Catalogue::open(&path);
        assert!(cat.read_settings().unwrap().keep_original);
        let s = cat.update_settings(&SettingsUpdate { keep_original: Some(false), ..Default::default() }).unwrap();
        assert!(!s.keep_original);
        assert!(!Catalogue::open(&path).settings().keep_original);
    }

    #[test]
    fn a_damaged_keep_original_value_counts_as_missing() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        cat.update_settings(&SettingsUpdate { keep_original: Some(true), ..Default::default() }).unwrap();
        cat.lock().execute("UPDATE preferences SET value = 'yes' WHERE key = ?1", params![KEY_KEEP_ORIGINAL]).unwrap();
        assert!(!cat.read_settings().unwrap().keep_original);
        assert!(!cat.settings().keep_original);
    }

    #[test]
    fn a_failed_preference_read_is_an_error_for_get_settings_only() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        cat.update_settings(&SettingsUpdate {
            keep_original: Some(true),
            lock_on_session_lock: Some(false),
            ..Default::default()
        })
        .unwrap();
        // Not damage that recreates the file: the table just can't be read.
        cat.lock().execute_batch("ALTER TABLE preferences RENAME TO preferences_moved;").unwrap();
        assert_eq!(cat.read_settings().unwrap_err().code, ErrorCode::Internal);
        // The controller still runs, on the defaults.
        assert_eq!(cat.settings(), Settings::default());
    }

    #[test]
    fn clear_deletes_rows_only() {
        let (tmp, path) = temp();
        let payload = tmp.path().join(".lockwell-data").join("pkg");
        std::fs::create_dir_all(&payload).unwrap();
        std::fs::write(payload.join("masterkey.cryptomator"), b"key").unwrap();
        let cat = Catalogue::open(&path);
        cat.note_item(&item(&payload, PackageId::new_random())).unwrap();
        cat.record_operation_started(OperationId::new_random(), LongOperation::Protect, None).unwrap();
        cat.update_settings(&SettingsUpdate { lock_on_session_lock: Some(false), ..Default::default() }).unwrap();
        cat.clear().unwrap();
        assert!(cat.list_items().unwrap().is_empty());
        assert!(cat.list_operations().unwrap().is_empty());
        assert!(!cat.settings().lock_on_session_lock, "settings aren't location rows");
        assert_eq!(std::fs::read(payload.join("masterkey.cryptomator")).unwrap(), b"key");
        assert!(path.is_file());
    }

    #[test]
    fn a_failed_clear_leaves_no_open_transaction_behind() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        cat.note_item(&item(Path::new("/before.lwfolder"), PackageId::new_random())).unwrap();
        cat.refuse_writes_for_tests();
        assert!(cat.clear().is_err());
        assert!(cat.lock().is_autocommit(), "the failed clear left a transaction open");
        cat.lock().execute_batch("PRAGMA query_only = 0;").unwrap();
        // A later write must be committed, not held in a forgotten transaction.
        cat.note_item(&item(Path::new("/after.lwfolder"), PackageId::new_random())).unwrap();
        drop(cat);
        let reopened = Catalogue::open(&path);
        assert_eq!(reopened.list_items().unwrap().len(), 2);
    }

    #[test]
    fn corrupt_file_is_recreated() {
        let (_tmp, path) = temp();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let cat = Catalogue::open(&path);
        assert!(cat.is_persistent());
        assert_eq!(cat.schema_version().unwrap(), CATALOGUE_SCHEMA_VERSION);
        cat.note_item(&item(Path::new("/p.lwfolder"), PackageId::new_random())).unwrap();
        drop(cat);
        let header = std::fs::read(&path).unwrap();
        assert!(header.starts_with(b"SQLite format 3\0"));
        assert_eq!(Catalogue::open(&path).list_items().unwrap().len(), 1);
    }

    #[test]
    fn database_without_tables_is_recreated() {
        let (_tmp, path) = temp();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_unix INTEGER NOT NULL);
                 INSERT INTO schema_migrations VALUES (1, 0);",
            )
            .unwrap();
        }
        let cat = Catalogue::open(&path);
        assert!(cat.is_persistent());
        assert!(cat.list_items().unwrap().is_empty());
    }

    #[test]
    fn newer_schema_is_left_alone() {
        let (_tmp, path) = temp();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_unix INTEGER NOT NULL);
                 INSERT INTO schema_migrations VALUES (99, 0);
                 CREATE TABLE future (x);",
            )
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let cat = Catalogue::open(&path);
        assert!(!cat.is_persistent());
        // The temporary catalogue still works.
        cat.note_item(&item(Path::new("/p.lwfolder"), PackageId::new_random())).unwrap();
        assert_eq!(cat.list_items().unwrap().len(), 1);
        drop(cat);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn directory_at_the_catalogue_path_falls_back_to_memory() {
        let (_tmp, path) = temp();
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("keep.txt"), b"x").unwrap();
        let cat = Catalogue::open(&path);
        assert!(!cat.is_persistent());
        assert_eq!(
            cat.settings(),
            Settings { keep_original: true, problem: Some(SettingsProblem::Unavailable), ..Settings::default() },
            "the saved settings aren't known, so the original is kept"
        );
        assert!(path.join("keep.txt").exists(), "nothing of the user's is removed");
    }

    /// A catalogue that was made again, or a temporary one, never deletes an original by a
    /// default the user didn't choose, and says why until the user chooses again.
    #[test]
    fn lost_settings_keep_the_original_and_say_so_until_the_user_chooses() {
        let (_tmp, path) = temp();
        {
            let cat = Catalogue::open(&path);
            cat.update_settings(&SettingsUpdate { keep_original: Some(false), ..Default::default() }).unwrap();
            assert_eq!(cat.read_settings().unwrap().problem, None);
        }
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let cat = Catalogue::open(&path);
        let settings = cat.read_settings().unwrap();
        assert_eq!((settings.keep_original, settings.problem), (true, Some(SettingsProblem::Recreated)));
        // Still so after a restart, and after other settings change.
        drop(cat);
        let cat = Catalogue::open(&path);
        let s =
            cat.update_settings(&SettingsUpdate { lock_on_session_lock: Some(false), ..Default::default() }).unwrap();
        assert_eq!((s.keep_original, s.problem), (true, Some(SettingsProblem::Recreated)));
        // The user chooses again: the choice counts and the problem is gone.
        let s = cat.update_settings(&SettingsUpdate { keep_original: Some(false), ..Default::default() }).unwrap();
        assert_eq!((s.keep_original, s.problem, s.lock_on_session_lock), (false, None, false));
        assert_eq!(Catalogue::open(&path).read_settings().unwrap().problem, None);

        // Damage found while running is the same. Only 1 catalogue has the file open, as in
        // the controller: Windows doesn't delete a file that's still open.
        drop(cat);
        let cat = Catalogue::open(&path);
        cat.lock().execute_batch("DROP TABLE known_items;").unwrap();
        cat.reset_locked(&mut cat.lock());
        assert_eq!(cat.read_settings().unwrap().problem, Some(SettingsProblem::Recreated));

        // A temporary catalogue: a choice made now counts, and the problem stays.
        let mem = Catalogue::memory_with_path(Some(path.clone()));
        mark_settings_problem(&mem.lock(), SettingsProblem::Unavailable);
        assert!(mem.read_settings().unwrap().keep_original);
        let s = mem.update_settings(&SettingsUpdate { keep_original: Some(false), ..Default::default() }).unwrap();
        assert_eq!((s.keep_original, s.problem), (false, Some(SettingsProblem::Unavailable)));
        for problem in [SettingsProblem::Recreated, SettingsProblem::Unavailable] {
            assert!(problem.message().contains("Keep the original"), "{problem:?}");
            assert!(!problem.message().contains(';'));
        }
    }

    /// Text SIDs of every ACE in the DACL of `path`, and whether the DACL is protected.
    #[cfg(windows)]
    fn file_dacl(path: &Path) -> (bool, Vec<String>) {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;

        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
            PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
        };

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated. `dacl` points into `sd`, freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "GetNamedSecurityInfoW failed");
        assert!(!dacl.is_null(), "no DACL means everyone has access");
        let (mut control, mut revision) = (0u16, 0u32);
        // SAFETY: `sd` is the valid descriptor returned above.
        assert_ne!(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) }, 0);
        let mut sids = Vec::new();
        // SAFETY: `dacl` is a valid ACL inside `sd`.
        for i in 0..u32::from(unsafe { (*dacl).AceCount }) {
            let mut ace: *mut std::ffi::c_void = ptr::null_mut();
            // SAFETY: `i` is below the ACE count.
            assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
            // SAFETY: allowed and denied ACEs share this layout: header, mask, then the SID.
            let sid = unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as *mut std::ffi::c_void };
            let mut text: *mut u16 = ptr::null_mut();
            // SAFETY: `sid` points to the SID inside the ACE. `text` is freed with LocalFree.
            assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
            // SAFETY: `text` is NUL-terminated, from ConvertSidToStringSidW.
            let len = (0..).take_while(|&n| unsafe { *text.add(n) } != 0).count();
            // SAFETY: `text` holds `len` UTF-16 units before the NUL.
            sids.push(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) }));
            // SAFETY: allocated by ConvertSidToStringSidW, freed once.
            unsafe { LocalFree(text.cast()) };
        }
        // SAFETY: allocated by GetNamedSecurityInfoW, freed once.
        unsafe { LocalFree(sd) };
        (control & SE_DACL_PROTECTED != 0, sids)
    }

    #[cfg(windows)]
    #[test]
    fn catalogue_file_is_private_on_windows() {
        let (_tmp, path) = temp();
        let cat = Catalogue::open(&path);
        cat.note_item(&item(Path::new("C:\\share\\Personal.lwfolder"), PackageId::new_random())).unwrap();
        let me = lockwell_platform::user_identity().unwrap();
        for checked in [path.parent().unwrap(), path.as_path()] {
            let (protected, sids) = file_dacl(checked);
            assert!(sids.contains(&me), "{}: {sids:?}", checked.display());
            for sid in &sids {
                assert!(sid == &me || sid == "S-1-5-18", "{} grants access to {sid}", checked.display());
            }
            if checked == path.parent().unwrap() {
                assert!(protected, "the private folder must not inherit its parent's ACL");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn catalogue_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, path) = temp();
        let _cat = Catalogue::open(&path);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
