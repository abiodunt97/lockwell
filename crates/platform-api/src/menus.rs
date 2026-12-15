//! Which protected items are unlocked, for the file manager's right-click entries: a locked
//! item offers Unlock and an unlocked one Lock, each with Remove protection.
//!
//! | Platform | How the entries learn it |
//! | --- | --- |
//! | Windows | The conditions of the Explorer entries in `HKCU` ([`crate::registry::show_unlocked`]) |
//! | macOS | [`UNLOCKED_ITEMS_FILE`] in the app folder, which the Finder extension reads |
//! | Linux | Not at all: Nautilus, Dolphin and Nemo can't show an entry on 1 file and not on another, so they offer Unlock and Lock on every protected item |
//!
//! The controller calls the [`ShowUnlocked`] from [`for_profile`] with every unlocked item's
//! launcher whenever that may have changed, and with none as it stops. Its unlocked views end
//! with it, as each engine worker stops once the controller is gone.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use lockwell_core::{ErrorCode, LwError, LwResult};

pub use crate::assoc::UNLOCKED_ITEMS_FILE;
use crate::{AppDirs, HOME_OVERRIDE_ENV};

/// Shows the file manager which items are unlocked: called with their launchers' paths. It
/// does nothing when nothing changed, so it can run often.
pub type ShowUnlocked = Box<dyn Fn(&[PathBuf]) -> LwResult<()> + Send + Sync>;

/// How the controller of the profile at `dirs` shows the unlocked items. `None` where nothing
/// shows them: on Linux, and on Windows for a profile that `LOCKWELL_HOME` moved, because the
/// Explorer entries belong to the account's own profile. On macOS a moved profile writes its
/// list in its own folder, which the Finder extension doesn't read.
pub fn for_profile(dirs: &AppDirs) -> Option<ShowUnlocked> {
    for_profile_with(dirs, |key| std::env::var_os(key))
}

/// [`for_profile`] with an explicit environment lookup.
pub fn for_profile_with(dirs: &AppDirs, lookup: impl Fn(&str) -> Option<OsString>) -> Option<ShowUnlocked> {
    let moved = lookup(HOME_OVERRIDE_ENV).is_some_and(|base| !base.is_empty());
    #[cfg(windows)]
    {
        let _ = dirs;
        (!moved).then(|| -> ShowUnlocked {
            Box::new(|items| crate::registry::show_unlocked(crate::registry::CLASSES_ROOT_SUBKEY, items))
        })
    }
    #[cfg(target_os = "macos")]
    {
        let _ = moved;
        let file = dirs.data_dir.join(UNLOCKED_ITEMS_FILE);
        Some(Box::new(move |items| write_unlocked_list(&file, items)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (dirs, moved);
        None
    }
}

/// The list the Finder extension reads: a JSON array of the paths, in the order given. A path
/// that isn't valid Unicode is left out: that item keeps both Unlock and Lock.
pub(crate) fn unlocked_items_json(items: &[PathBuf]) -> String {
    let paths: Vec<String> = items.iter().filter_map(|item| item.to_str()).map(json_string).collect();
    format!("[{}]\n", paths.join(","))
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Write the list to `file` unless it already says the same. It's written to a temporary
/// name beside it and renamed into place, so the Finder extension never reads half a list.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn write_unlocked_list(file: &Path, items: &[PathBuf]) -> LwResult<()> {
    let text = unlocked_items_json(items);
    if std::fs::read(file).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(());
    }
    let failed =
        |e: std::io::Error| LwError::from_io(ErrorCode::PermissionDenied, &format!("writing {}", file.display()), &e);
    let mut temporary = file.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut out = std::fs::File::create(&temporary).map_err(failed)?;
    out.write_all(text.as_bytes()).map_err(failed)?;
    drop(out);
    std::fs::rename(&temporary, file).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_json_with_every_path() {
        assert_eq!(unlocked_items_json(&[]), "[]\n");
        let items =
            [PathBuf::from("/Users/sam/Tax \"2024\".lwfolder"), PathBuf::from("/Users/sam/a\\b\n\u{e9}.lwfile")];
        let text = unlocked_items_json(&items);
        let back: Vec<String> = serde_json::from_str(&text).unwrap();
        assert_eq!(back, ["/Users/sam/Tax \"2024\".lwfolder", "/Users/sam/a\\b\n\u{e9}.lwfile"]);
    }

    #[test]
    fn the_list_is_replaced_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(UNLOCKED_ITEMS_FILE);
        write_unlocked_list(&file, &[PathBuf::from("/a.lwfolder")]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "[\"/a.lwfolder\"]\n");
        write_unlocked_list(&file, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "[]\n");
        let names: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, [UNLOCKED_ITEMS_FILE], "no temporary file is left");
    }

    /// A profile that `LOCKWELL_HOME` moved, a test's for example, never changes the
    /// account's Explorer entries. Linux has nothing to change.
    #[test]
    fn only_the_accounts_own_profile_changes_the_explorer_entries() {
        let dirs = AppDirs::under_base(&std::env::temp_dir().join("lockwell-menus-test")).unwrap();
        let moved = for_profile_with(&dirs, |key| (key == HOME_OVERRIDE_ENV).then(|| OsString::from("C:\\x")));
        let own = for_profile_with(&dirs, |_| None);
        if cfg!(windows) {
            assert!(moved.is_none() && own.is_some());
        } else if cfg!(target_os = "macos") {
            assert!(moved.is_some() && own.is_some());
        } else {
            assert!(moved.is_none() && own.is_none());
        }
    }
}
