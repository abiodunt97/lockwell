//! Per-user Windows registration of the association data (plan section 9.1).
//!
//! Values from [`crate::assoc`] are written below `HKEY_CURRENT_USER\<root_subkey>`. For a
//! real registration the root is [`CLASSES_ROOT_SUBKEY`] (`Software\Classes`), the
//! per-user part of `HKEY_CLASSES_ROOT`. No admin rights are needed and nothing outside the
//! current user's hive changes. `register-shell` uses [`register_for_current_user`], which
//! writes the desktop app's values ([`crate::assoc::windows_desktop_registration`]) after
//! removing what an older build registered.
//!
//! Only 2 kinds of root are accepted: `Software\Classes`, and test roots named
//! `Software\Lockwell-Test-<letters, digits, hyphens>`. Tests must use a test root, so
//! they never touch the real registration.
//!
//! `UserChoice` keys are never written or deleted. Windows protects them, and the user's
//! choice of default app wins over this registration.

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;

use lockwell_core::{ErrorCode, LwError, LwResult};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_NONE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteTreeW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW,
    RegQueryInfoKeyW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};

use crate::assoc::{
    DOCUMENT_TYPES, RegistryData, RegistryValue, WINDOWS_APPLIES_TO, WINDOWS_LOCK_NOW_VERB, WINDOWS_NO_ITEM_QUERY,
    WINDOWS_OPEN_UNLOCKED_VERB, windows_owned_trees, windows_unlocked_query,
};
use crate::win::wide_str;

/// Root of the per-user class registrations.
pub const CLASSES_ROOT_SUBKEY: &str = r"Software\Classes";
/// Prefix of the only other accepted roots, for tests.
pub const TEST_ROOT_PREFIX: &str = r"Software\Lockwell-Test-";

fn is_test_root(root: &str) -> bool {
    root.len() > TEST_ROOT_PREFIX.len()
        && root[..TEST_ROOT_PREFIX.len()].eq_ignore_ascii_case(TEST_ROOT_PREFIX)
        && root[TEST_ROOT_PREFIX.len()..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_classes_root(root: &str) -> bool {
    root.eq_ignore_ascii_case(CLASSES_ROOT_SUBKEY)
}

fn check_root(root: &str) -> LwResult<()> {
    if is_classes_root(root) || is_test_root(root) {
        Ok(())
    } else {
        Err(LwError::internal("registration root must be Software\\Classes or a Lockwell test root"))
    }
}

/// A relative key path with no empty parts and no NUL.
fn check_key(key: &str) -> LwResult<()> {
    if key.is_empty() || key.contains('\0') || key.split('\\').any(str::is_empty) {
        return Err(LwError::internal("malformed registry key path"));
    }
    Ok(())
}

/// True for keys Lockwell may write in the real classes root: inside one of its owned
/// trees, or exactly an extension key or its `OpenWithProgids` subkey. `UserChoice` and
/// any other subkey of an extension key are refused.
fn is_owned_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let in_tree = windows_owned_trees().iter().any(|tree| {
        let tree = tree.to_ascii_lowercase();
        lower == tree || lower.starts_with(&format!("{tree}\\"))
    });
    let ext_key = DOCUMENT_TYPES.iter().any(|d| {
        let ext = format!(".{}", d.extension);
        lower == ext || lower == format!("{ext}\\openwithprogids")
    });
    in_tree || ext_key
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegCreateKeyExW or RegOpenKeyExW and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn reg_error(context: &str, rc: WIN32_ERROR) -> LwError {
    let e = std::io::Error::from_raw_os_error(rc as i32);
    LwError::from_io(ErrorCode::PermissionDenied, context, &e)
}

fn create_key(path: &str) -> LwResult<Key> {
    let wide = wide_str(path);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated, no class or security attributes are passed, and
    // `key` receives a handle owned by the returned guard.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(reg_error("create registry key", rc));
    }
    Ok(Key(key))
}

fn open_key(path: &str) -> LwResult<Option<Key>> {
    let wide = wide_str(path);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and `key` receives a handle owned by the guard.
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &mut key) };
    match rc {
        ERROR_SUCCESS => Ok(Some(Key(key))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        rc => Err(reg_error("open registry key", rc)),
    }
}

fn set_value(key: &Key, name: Option<&str>, data: &RegistryData) -> LwResult<()> {
    let name_w = name.map(wide_str);
    let name_ptr = name_w.as_ref().map_or(ptr::null(), |n| n.as_ptr());
    let rc = match data {
        RegistryData::String(text) => {
            if text.contains('\0') {
                return Err(LwError::internal("registry string contains NUL"));
            }
            let w = wide_str(text);
            let bytes = (w.len() * 2) as u32;
            // SAFETY: `key` is open with KEY_SET_VALUE. `w` is NUL-terminated and `bytes`
            // covers exactly its units, terminator included, as REG_SZ requires.
            unsafe { RegSetValueExW(key.0, name_ptr, 0, REG_SZ, w.as_ptr() as *const u8, bytes) }
        }
        // SAFETY: REG_NONE with no data. A null pointer with length 0 is allowed.
        RegistryData::Empty => unsafe { RegSetValueExW(key.0, name_ptr, 0, REG_NONE, ptr::null(), 0) },
    };
    if rc != ERROR_SUCCESS {
        return Err(reg_error("set registry value", rc));
    }
    Ok(())
}

fn join(root: &str, key: &str) -> String {
    format!("{root}\\{key}")
}

/// Write `values` below `HKCU\<root_subkey>`. Existing values with the same names are
/// replaced. Writing is idempotent, so a failed run can simply be repeated. After a real
/// registration the shell is told that associations changed (`SHChangeNotify`).
///
/// Every value is checked before anything is written. In the real classes root only
/// Lockwell's own keys are accepted (see [`crate::assoc::windows_owned_trees`] and the
/// 2 extension keys).
pub fn apply_registry(root_subkey: &str, values: &[RegistryValue]) -> LwResult<()> {
    check_values(root_subkey, values)?;
    write_values(root_subkey, values)?;
    if is_classes_root(root_subkey) {
        notify_shell();
    }
    Ok(())
}

/// The checks of [`apply_registry`], before anything is written or removed.
fn check_values(root_subkey: &str, values: &[RegistryValue]) -> LwResult<()> {
    check_root(root_subkey)?;
    for v in values {
        check_key(&v.key)?;
        if is_classes_root(root_subkey) && !is_owned_key(&v.key) {
            return Err(LwError::internal("refusing to write a registry key Lockwell doesn't own"));
        }
    }
    Ok(())
}

fn write_values(root_subkey: &str, values: &[RegistryValue]) -> LwResult<()> {
    for v in values {
        let key = create_key(&join(root_subkey, &v.key))?;
        set_value(&key, v.name.as_deref(), &v.data)?;
    }
    Ok(())
}

/// Replace Lockwell's registration below `HKCU\<root_subkey>` with `values`. Everything
/// [`remove_registry`] removes goes first (verbs, ProgIDs and extension values that an
/// older build wrote), then `values` are written. Both steps touch only Lockwell's own
/// keys. The values are checked before anything is removed, so a refused registration
/// leaves the old one in place. Like [`apply_registry`], it can simply be repeated.
pub fn replace_registry(root_subkey: &str, values: &[RegistryValue]) -> LwResult<()> {
    check_values(root_subkey, values)?;
    remove_values(root_subkey)?;
    write_values(root_subkey, values)?;
    if is_classes_root(root_subkey) {
        notify_shell();
    }
    Ok(())
}

/// Remove Lockwell's registration below `HKCU\<root_subkey>`.
///
/// The ProgIDs and the 2 context menu verb keys are deleted with everything inside them.
/// In the extension keys only Lockwell's values are deleted: the default value and
/// `Content Type` when they still hold Lockwell's data, and the `OpenWithProgids` entry.
/// Extension keys left empty are then deleted. Missing keys are fine. The root key itself
/// and shared parents such as `Directory\shell` are never deleted.
pub fn remove_registry(root_subkey: &str) -> LwResult<()> {
    check_root(root_subkey)?;
    remove_values(root_subkey)?;
    if is_classes_root(root_subkey) {
        notify_shell();
    }
    Ok(())
}

/// The removal of [`remove_registry`], after the root was checked.
fn remove_values(root_subkey: &str) -> LwResult<()> {
    for tree in windows_owned_trees() {
        delete_tree(&join(root_subkey, tree))?;
    }
    for d in &DOCUMENT_TYPES {
        let ext_path = join(root_subkey, &format!(".{}", d.extension));
        let progids_path = format!("{ext_path}\\OpenWithProgids");
        if let Some(key) = open_key(&progids_path)? {
            delete_value(&key, Some(d.prog_id))?;
            let empty = is_empty(&key)?;
            drop(key);
            if empty {
                delete_key(&progids_path)?;
            }
        }
        if let Some(key) = open_key(&ext_path)? {
            if read_string(&ext_path, None)?.as_deref() == Some(d.prog_id) {
                delete_value(&key, None)?;
            }
            if read_string(&ext_path, Some("Content Type"))?.as_deref() == Some(d.mime_type) {
                delete_value(&key, Some("Content Type"))?;
            }
            let empty = is_empty(&key)?;
            drop(key);
            if empty {
                delete_key(&ext_path)?;
            }
        }
    }
    Ok(())
}

/// Show the entries for an unlocked item on exactly the protected items at `items`: Open
/// (their double-click action) and Lock, in place of Unlock. Every other protected item gets
/// Unlock. It changes only the `AppliesTo` conditions
/// ([`crate::assoc::windows_unlocked_query`]) of an existing registration below
/// `HKCU\<root_subkey>`, and nothing when they're already right, so it can run often.
///
/// A ProgID registered without the Open entry, by an older build, is left alone: hiding its
/// Unlock would make Lock the double-click action. The conditions change in an order that
/// gives every item Unlock or Open at every moment, so a double-click never runs Lock or
/// Remove protection, even while they change.
pub fn show_unlocked(root_subkey: &str, items: &[PathBuf]) -> LwResult<()> {
    check_root(root_subkey)?;
    let unlocked = windows_unlocked_query(items);
    let locked = (unlocked != WINDOWS_NO_ITEM_QUERY).then(|| format!("NOT ({unlocked})"));
    for d in &DOCUMENT_TYPES {
        let shell = join(root_subkey, &format!(r"{}\shell", d.prog_id));
        let unlock_path = format!(r"{shell}\open");
        let open_path = format!(r"{shell}\{WINDOWS_OPEN_UNLOCKED_VERB}");
        let lock_path = format!(r"{shell}\{WINDOWS_LOCK_NOW_VERB}");
        let (Some(unlock), Some(open), Some(lock)) =
            (open_key(&unlock_path)?, open_key(&open_path)?, open_key(&lock_path)?)
        else {
            continue;
        };
        let condition = |path: &str| read_string(path, Some(WINDOWS_APPLIES_TO));
        let open_before = condition(&open_path)?;
        if condition(&unlock_path)? == locked
            && open_before.as_deref() == Some(unlocked.as_str())
            && condition(&lock_path)?.as_deref() == Some(unlocked.as_str())
        {
            continue;
        }
        let set = |key: &Key, query: String| set_value(key, Some(WINDOWS_APPLIES_TO), &RegistryData::String(query));
        // 1. Open on the items unlocked before and now, so the next step leaves none without
        //    Unlock or Open.
        let before = open_before.unwrap_or_else(|| WINDOWS_NO_ITEM_QUERY.to_owned());
        if before != unlocked {
            set(&open, format!("({before}) OR ({unlocked})"))?;
        }
        // 2. Unlock on every item that isn't unlocked now.
        match &locked {
            Some(query) => set(&unlock, query.clone())?,
            None => delete_value(&unlock, Some(WINDOWS_APPLIES_TO))?,
        }
        // 3. Open and Lock on the items unlocked now.
        set(&open, unlocked.clone())?;
        set(&lock, unlocked.clone())?;
    }
    Ok(())
}

/// Register the desktop app at `desktop_exe` below `HKCU\<root_subkey>`
/// ([`crate::assoc::windows_desktop_registration`]): both document types and the "Lock
/// folder" and "Lock file" verbs. It replaces whatever Lockwell registered there before, so
/// on a machine registered by an older build every verb runs the desktop app. Every item
/// counts as locked until the controller says which are unlocked ([`show_unlocked`]).
pub fn register_desktop(root_subkey: &str, desktop_exe: &std::path::Path) -> LwResult<()> {
    let values = crate::assoc::windows_desktop_registration(desktop_exe)?;
    replace_registry(root_subkey, &values)
}

/// Register the desktop app at `desktop_exe` for the current user in
/// `HKCU\Software\Classes`. See [`register_desktop`].
pub fn register_for_current_user(desktop_exe: &std::path::Path) -> LwResult<()> {
    register_desktop(CLASSES_ROOT_SUBKEY, desktop_exe)
}

/// Remove the current user's registration from `HKCU\Software\Classes`.
pub fn unregister_for_current_user() -> LwResult<()> {
    remove_registry(CLASSES_ROOT_SUBKEY)
}

/// Read a `REG_SZ` value below `HKCU`. `None` when the key or value doesn't exist.
pub fn read_string(full_subkey: &str, name: Option<&str>) -> LwResult<Option<String>> {
    let key_w = wide_str(full_subkey);
    let name_w = name.map(wide_str);
    let name_ptr = name_w.as_ref().map_or(ptr::null(), |n| n.as_ptr());
    let mut bytes: u32 = 0;
    // SAFETY: size query. Both strings are NUL-terminated, no data buffer is passed.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key_w.as_ptr(),
            name_ptr,
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes,
        )
    };
    match rc {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Ok(None),
        rc => return Err(reg_error("read registry value", rc)),
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2) + 1];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: `buf` is writable for `len` bytes. RegGetValueW NUL-terminates REG_SZ data.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key_w.as_ptr(),
            name_ptr,
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
        )
    };
    match rc {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Ok(None),
        rc => return Err(reg_error("read registry value", rc)),
    }
    let units = (len as usize / 2).min(buf.len());
    let text = &buf[..units];
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    Ok(Some(String::from_utf16_lossy(&text[..end])))
}

/// True when a key exists below `HKCU`.
pub fn key_exists(full_subkey: &str) -> LwResult<bool> {
    Ok(open_key(full_subkey)?.is_some())
}

/// Delete a test root (`Software\Lockwell-Test-...`) with everything in it. Refuses any
/// other root.
pub fn delete_test_root(root_subkey: &str) -> LwResult<()> {
    if !is_test_root(root_subkey) {
        return Err(LwError::internal("only Lockwell test roots can be deleted"));
    }
    delete_tree(root_subkey)
}

fn delete_tree(path: &str) -> LwResult<()> {
    let wide = wide_str(path);
    // SAFETY: `wide` is NUL-terminated. Deletes that subkey of HKCU with all its contents.
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
    match rc {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => {}
        rc => return Err(reg_error("delete registry tree", rc)),
    }
    // Make sure the named key itself is gone too. Already gone counts as success.
    delete_key(path)
}

fn delete_key(path: &str) -> LwResult<()> {
    let wide = wide_str(path);
    // SAFETY: `wide` is NUL-terminated. Fails if the key has subkeys, which is intended.
    let rc = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide.as_ptr()) };
    match rc {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        rc => Err(reg_error("delete registry key", rc)),
    }
}

fn delete_value(key: &Key, name: Option<&str>) -> LwResult<()> {
    let name_w = name.map(wide_str);
    let name_ptr = name_w.as_ref().map_or(ptr::null(), |n| n.as_ptr());
    // SAFETY: `key` is open with KEY_SET_VALUE. A null name is the default value.
    let rc = unsafe { RegDeleteValueW(key.0, name_ptr) };
    match rc {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        rc => Err(reg_error("delete registry value", rc)),
    }
}

/// True when the key has no values and no subkeys.
fn is_empty(key: &Key) -> LwResult<bool> {
    let mut subkeys: u32 = 0;
    let mut values: u32 = 0;
    // SAFETY: `key` is open with KEY_QUERY_VALUE. Only the 2 counters are requested.
    let rc = unsafe {
        RegQueryInfoKeyW(
            key.0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            &mut subkeys,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut values,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(reg_error("query registry key", rc));
    }
    Ok(subkeys == 0 && values == 0)
}

fn notify_shell() {
    // SAFETY: SHCNE_ASSOCCHANGED takes no items. Both item pointers must be null.
    unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, ptr::null(), ptr::null()) };
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use lockwell_core::OperationId;

    use super::*;
    use crate::assoc::{windows_desktop_registration, windows_registration};

    /// Deletes the test root when dropped, even if an assertion failed.
    struct TestRoot(String);

    impl TestRoot {
        fn new() -> Self {
            let id = OperationId::new_random().to_canonical();
            let root = format!("{TEST_ROOT_PREFIX}{id}");
            assert!(is_test_root(&root));
            Self(root)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = delete_test_root(&self.0);
        }
    }

    #[test]
    fn desktop_verbs_and_icons_round_trip_in_isolated_registry() {
        let root = TestRoot::new();
        let exe = Path::new(r"C:\Lockwell & Tools\lockwell-desktop.exe");
        let values = windows_desktop_registration(exe).unwrap();
        apply_registry(&root.0, &values).unwrap();
        for prog_id in ["Lockwell.ProtectedFolder", "Lockwell.ProtectedFile"] {
            for (verb_key, verb, label) in [
                ("open", "open", "Unlock"),
                ("Lockwell.Open", "open", "Open"),
                ("Lockwell.LockNow", "lock", "Lock"),
                ("Lockwell.RemoveProtection", "restore", "Remove protection"),
            ] {
                let key = join(&root.0, &format!(r"{prog_id}\shell\{verb_key}"));
                assert_eq!(
                    read_string(&format!(r"{key}\command"), None).unwrap(),
                    Some(format!("\"{}\" {verb} \"%1\"", exe.display())),
                    "{prog_id} {verb}"
                );
                assert_eq!(read_string(&key, None).unwrap().as_deref(), Some(label));
                assert_eq!(read_string(&key, Some("Icon")).unwrap(), Some(format!("\"{}\",0", exe.display())));
            }
            assert!(!key_exists(&join(&root.0, &format!(r"{prog_id}\shell\Lockwell.ChangePassword"))).unwrap());
            assert_eq!(
                read_string(&join(&root.0, &format!(r"{prog_id}\DefaultIcon")), None).unwrap(),
                Some(format!("\"{}\",0", exe.display()))
            );
            assert_eq!(
                read_string(&join(&root.0, &format!(r"{prog_id}\shell\open")), None).unwrap().as_deref(),
                Some("Unlock")
            );
        }
        for (key, verb) in [
            (r"Directory\shell\Lockwell.Lock\command", "protect-folder"),
            (r"*\shell\Lockwell.LockFile\command", "protect-file"),
        ] {
            assert_eq!(
                read_string(&join(&root.0, key), None).unwrap(),
                Some(format!("\"{}\" {verb} \"%1\"", exe.display()))
            );
        }
        assert_eq!(
            read_string(&join(&root.0, r"*\shell\Lockwell.LockFile"), Some("AppliesTo")).unwrap(),
            Some(crate::assoc::windows_not_a_launcher_query()),
            "Lock file stays off protected items"
        );
        assert_eq!(read_string(&join(&root.0, ".lwfile"), None).unwrap().as_deref(), Some("Lockwell.ProtectedFile"));
        assert!(!key_exists(&join(&root.0, r".lwfolder\UserChoice")).unwrap());
        assert!(!key_exists(&join(&root.0, r".lwfile\UserChoice")).unwrap());
        remove_registry(&root.0).unwrap();
        for gone in [
            "Lockwell.ProtectedFolder",
            "Lockwell.ProtectedFile",
            ".lwfolder",
            ".lwfile",
            r"Directory\shell\Lockwell.Lock",
            r"*\shell\Lockwell.LockFile",
        ] {
            assert!(!key_exists(&join(&root.0, gone)).unwrap(), "{gone} must be gone after unregistering");
        }
        assert!(key_exists(&join(&root.0, r"*\shell")).unwrap(), "shared parents stay");
    }

    #[test]
    fn root_guard() {
        assert!(check_root(r"Software\Classes").is_ok());
        assert!(check_root(r"software\classes").is_ok());
        assert!(check_root(r"Software\Lockwell-Test-abc-123").is_ok());
        for bad in [
            "",
            "Software",
            r"Software\Microsoft",
            r"Software\Classes\Directory",
            r"Software\Lockwell-Test-",
            r"Software\Lockwell-Test-abc\..\Classes",
            r"Software\Lockwell-Test-abc\sub",
            r"Software\Lockwell-Test-a b",
        ] {
            assert!(check_root(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(delete_test_root(r"Software\Classes").is_err());
        assert!(apply_registry(r"Software\Microsoft", &[]).is_err());
        assert!(remove_registry(r"Software\Microsoft").is_err());
    }

    #[test]
    fn real_root_accepts_only_owned_keys() {
        // Pure check only. This test never calls the registry with the real root.
        let values = windows_registration(Path::new(r"C:\Program Files\Lockwell\lockwell.exe")).unwrap();
        for v in &values {
            assert!(is_owned_key(&v.key), "{} must count as owned", v.key);
        }
        for foreign in [
            r".lwfolder\UserChoice",
            r".txt",
            r"Directory\shell",
            r"Directory\shell\OtherApp",
            r"*\shell",
            r"Lockwell.ProtectedFolderX",
            r"Software\Microsoft",
            r".lwfolderx",
        ] {
            assert!(!is_owned_key(foreign), "{foreign} must not count as owned");
        }
    }

    #[test]
    fn apply_and_remove_under_test_root() {
        let root = TestRoot::new();
        let exe = Path::new(r"C:\Program Files\Lockwell\lockwell.exe");
        let values = windows_registration(exe).unwrap();
        apply_registry(&root.0, &values).unwrap();
        // Applying twice is harmless.
        apply_registry(&root.0, &values).unwrap();

        for v in &values {
            let full = join(&root.0, &v.key);
            match &v.data {
                RegistryData::String(expected) => {
                    let got = read_string(&full, v.name.as_deref()).unwrap();
                    assert_eq!(got.as_deref(), Some(expected.as_str()), "{full} {:?}", v.name);
                }
                RegistryData::Empty => assert!(key_exists(&full).unwrap(), "{full}"),
            }
        }
        assert_eq!(
            read_string(&join(&root.0, r"Lockwell.ProtectedFolder\shell\open\command"), None).unwrap().as_deref(),
            Some(r#""C:\Program Files\Lockwell\lockwell.exe" open "%1""#)
        );

        // A foreign value in an extension key and a sibling verb must survive removal.
        let ext = join(&root.0, ".lwfolder");
        apply_registry(
            &root.0,
            &[
                RegistryValue {
                    key: ".lwfolder".into(),
                    name: Some("OtherApp".into()),
                    data: RegistryData::String("keep".into()),
                },
                RegistryValue {
                    key: r"Directory\shell\OtherApp.Verb".into(),
                    name: None,
                    data: RegistryData::String("Other".into()),
                },
            ],
        )
        .unwrap();

        remove_registry(&root.0).unwrap();
        // Removing again is harmless.
        remove_registry(&root.0).unwrap();

        for tree in windows_owned_trees() {
            assert!(!key_exists(&join(&root.0, tree)).unwrap(), "{tree} must be gone");
        }
        assert!(!key_exists(&join(&root.0, r".lwfile")).unwrap(), ".lwfile had only Lockwell values");
        assert!(key_exists(&ext).unwrap(), ".lwfolder still holds another app's value");
        assert_eq!(read_string(&ext, Some("OtherApp")).unwrap().as_deref(), Some("keep"));
        assert_eq!(read_string(&ext, None).unwrap(), None, "default value pointed at Lockwell");
        assert!(!key_exists(&join(&root.0, r".lwfolder\OpenWithProgids")).unwrap());
        assert!(key_exists(&join(&root.0, r"Directory\shell\OtherApp.Verb")).unwrap());
        assert!(key_exists(&join(&root.0, r"Directory\shell")).unwrap(), "shared parents stay");

        let name = root.0.clone();
        drop(root);
        assert!(!key_exists(&name).unwrap(), "test root must be deleted");
    }

    /// Names of the direct subkeys of `HKCU\<path>`, sorted.
    fn subkeys(path: &str) -> Vec<String> {
        use windows_sys::Win32::System::Registry::{KEY_ENUMERATE_SUB_KEYS, RegEnumKeyExW};
        let wide = wide_str(path);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated and `key` receives a handle owned by the guard.
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, KEY_ENUMERATE_SUB_KEYS, &mut key) };
        assert_eq!(rc, ERROR_SUCCESS, "open {path}");
        let key = Key(key);
        let mut names = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: `name` is writable for `len` units. No class or time is requested.
            let rc = unsafe {
                RegEnumKeyExW(
                    key.0,
                    index,
                    name.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            names.push(String::from_utf16_lossy(&name[..len as usize]));
        }
        names.sort();
        names
    }

    #[test]
    fn upgrading_a_console_registration_leaves_only_the_desktop_verbs() {
        let root = TestRoot::new();
        let console = windows_registration(Path::new(r"C:\Lockwell\lockwell.exe")).unwrap();
        apply_registry(&root.0, &console).unwrap();
        assert!(key_exists(&join(&root.0, r"*\shell\Lockwell.LockFile")).unwrap(), "the old build's file verb");

        let desktop_exe = Path::new(r"C:\Lockwell\lockwell-desktop.exe");
        register_desktop(&root.0, desktop_exe).unwrap();

        // Every desktop value is there, and nothing else from the console registration.
        let desktop = windows_desktop_registration(desktop_exe).unwrap();
        for v in &desktop {
            let full = join(&root.0, &v.key);
            match &v.data {
                RegistryData::String(expected) => {
                    assert_eq!(read_string(&full, v.name.as_deref()).unwrap().as_deref(), Some(expected.as_str()))
                }
                RegistryData::Empty => assert!(key_exists(&full).unwrap(), "{full}"),
            }
        }
        for v in console.iter().filter(|v| !desktop.iter().any(|d| d.key == v.key && d.name == v.name)) {
            if let RegistryData::String(_) = v.data {
                assert_eq!(
                    read_string(&join(&root.0, &v.key), v.name.as_deref()).unwrap(),
                    None,
                    "{} {:?}",
                    v.key,
                    v.name
                );
            }
        }
        for prog_id in ["Lockwell.ProtectedFolder", "Lockwell.ProtectedFile"] {
            let shell = join(&root.0, &format!(r"{prog_id}\shell"));
            assert_eq!(subkeys(&shell), ["Lockwell.LockNow", "Lockwell.Open", "Lockwell.RemoveProtection", "open"]);
            for verb in subkeys(&shell) {
                let command = read_string(&format!(r"{shell}\{verb}\command"), None).unwrap().unwrap();
                assert!(command.starts_with(r#""C:\Lockwell\lockwell-desktop.exe" "#), "{prog_id} {verb}: {command}");
            }
        }
        assert_eq!(subkeys(&join(&root.0, r"Directory\shell")), ["Lockwell.Lock"]);
        assert_eq!(subkeys(&join(&root.0, r"*\shell")), ["Lockwell.LockFile"]);
        assert_eq!(
            read_string(&join(&root.0, r"*\shell\Lockwell.LockFile\command"), None).unwrap().as_deref(),
            Some(r#""C:\Lockwell\lockwell-desktop.exe" protect-file "%1""#),
            "the console verb now runs the desktop app"
        );
    }

    #[test]
    fn a_bad_desktop_path_leaves_the_old_registration_alone() {
        let root = TestRoot::new();
        let console = windows_registration(Path::new(r"C:\Lockwell\lockwell.exe")).unwrap();
        apply_registry(&root.0, &console).unwrap();
        assert!(register_desktop(&root.0, Path::new(r"C:\100%1\lockwell-desktop.exe")).is_err());
        assert!(key_exists(&join(&root.0, "Lockwell.ProtectedFolder")).unwrap(), "nothing removed");
    }

    /// The `AppliesTo` condition of `verb` on `prog_id`, `None` when there's none.
    fn condition(root: &TestRoot, prog_id: &str, verb: &str) -> Option<String> {
        read_string(&join(&root.0, &format!(r"{prog_id}\shell\{verb}")), Some(WINDOWS_APPLIES_TO)).unwrap()
    }

    #[test]
    fn unlocked_items_get_open_and_lock_in_place_of_unlock() {
        let root = TestRoot::new();
        register_desktop(&root.0, Path::new(r"C:\Lockwell\lockwell-desktop.exe")).unwrap();
        let folders = "Lockwell.ProtectedFolder";
        // Registered, every item counts as locked.
        assert_eq!(condition(&root, folders, "open"), None);
        assert_eq!(condition(&root, folders, "Lockwell.Open").as_deref(), Some(WINDOWS_NO_ITEM_QUERY));
        assert_eq!(condition(&root, folders, "Lockwell.LockNow").as_deref(), Some(WINDOWS_NO_ITEM_QUERY));

        let items = [PathBuf::from(r"\\?\C:\Users\Sam\Tax.lwfolder"), PathBuf::from(r"C:\Users\Sam\Scan.pdf.lwfile")];
        show_unlocked(&root.0, &items).unwrap();
        let unlocked = r#"System.ItemPathDisplay:="C:\Users\Sam\Tax.lwfolder" OR System.ItemPathDisplay:="C:\Users\Sam\Scan.pdf.lwfile""#;
        for prog_id in ["Lockwell.ProtectedFolder", "Lockwell.ProtectedFile"] {
            assert_eq!(condition(&root, prog_id, "open"), Some(format!("NOT ({unlocked})")));
            assert_eq!(condition(&root, prog_id, "Lockwell.Open").as_deref(), Some(unlocked));
            assert_eq!(condition(&root, prog_id, "Lockwell.LockNow").as_deref(), Some(unlocked));
            assert_eq!(
                condition(&root, prog_id, "Lockwell.RemoveProtection"),
                None,
                "Remove protection is on every item"
            );
        }
        // The same items again change nothing.
        show_unlocked(&root.0, &items).unwrap();
        assert_eq!(condition(&root, folders, "Lockwell.Open").as_deref(), Some(unlocked));

        // All locked again: back to how registering left it.
        show_unlocked(&root.0, &[]).unwrap();
        assert_eq!(condition(&root, folders, "open"), None);
        assert_eq!(condition(&root, folders, "Lockwell.Open").as_deref(), Some(WINDOWS_NO_ITEM_QUERY));
        assert_eq!(condition(&root, folders, "Lockwell.LockNow").as_deref(), Some(WINDOWS_NO_ITEM_QUERY));
    }

    /// An older build's registration has no Open entry, so its Unlock stays on every item:
    /// hiding it would make Lock the double-click action. Without a registration nothing is
    /// written.
    #[test]
    fn a_registration_without_open_is_left_alone() {
        let root = TestRoot::new();
        show_unlocked(&root.0, &[PathBuf::from(r"C:\Tax.lwfolder")]).unwrap();
        assert!(!key_exists(&root.0).unwrap(), "no registration, nothing written");
        apply_registry(&root.0, &windows_registration(Path::new(r"C:\Lockwell\lockwell.exe")).unwrap()).unwrap();
        show_unlocked(&root.0, &[PathBuf::from(r"C:\Tax.lwfolder")]).unwrap();
        for prog_id in ["Lockwell.ProtectedFolder", "Lockwell.ProtectedFile"] {
            assert_eq!(condition(&root, prog_id, "open"), None);
            assert_eq!(condition(&root, prog_id, "Lockwell.LockNow"), None);
        }
        assert!(show_unlocked(r"Software\Microsoft", &[]).is_err());
    }

    #[test]
    fn malformed_keys_are_refused_before_writing() {
        let root = TestRoot::new();
        let bad = [RegistryValue { key: r"a\\b".into(), name: None, data: RegistryData::Empty }];
        assert!(apply_registry(&root.0, &bad).is_err());
        assert!(!key_exists(&root.0).unwrap(), "nothing may be written when validation fails");
    }
}
