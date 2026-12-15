//! Windows cloud files, as OneDrive makes them (audit 2026-12-15, the open OneDrive question).
//! The test makes real placeholders in a throwaway sync root and unregisters it again.
#![cfg(windows)]
mod common;

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use common::write;
use lockwell_core::{CancelToken, NoProgress};
use lockwell_storage::hash::hash_inventory_files;
use lockwell_storage::scan::{ScanIssue, ScanPolicy, scan_tree};
use lockwell_storage::{EntryType, fsx};

#[repr(C)]
struct Registration {
    size: u32,
    name: *const u16,
    version: *const u16,
    root_identity: *const c_void,
    root_identity_length: u32,
    file_identity: *const c_void,
    file_identity_length: u32,
    provider_id: [u8; 16],
}

/// Full hydration, and every folder always listed in full.
#[repr(C)]
struct Policies {
    size: u32,
    hydration: [u16; 2],
    population: [u16; 2],
    in_sync: u32,
    hard_link: u32,
    management: u32,
}

#[repr(C)]
struct Placeholder {
    name: *const u16,
    times: [i64; 4],
    attributes: u32,
    size: i64,
    identity: *const c_void,
    identity_length: u32,
    flags: u32,
    result: i32,
    usn: i64,
}

#[link(name = "cldapi")]
unsafe extern "system" {
    fn CfRegisterSyncRoot(path: *const u16, reg: *const Registration, policies: *const Policies, flags: u32) -> i32;
    fn CfUnregisterSyncRoot(path: *const u16) -> i32;
    fn CfConvertToPlaceholder(
        file: *mut c_void,
        id: *const c_void,
        len: u32,
        flags: u32,
        usn: *mut i64,
        o: *mut c_void,
    ) -> i32;
    fn CfCreatePlaceholders(base: *const u16, items: *mut Placeholder, count: u32, flags: u32, done: *mut u32) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlSetThreadPlaceholderCompatibilityMode(mode: i8) -> i8;
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// A sync root that's unregistered when the test ends, however it ends.
struct SyncRoot(Vec<u16>);

impl SyncRoot {
    fn register(path: &Path) -> Option<Self> {
        let (name, version, root) = (wide("LockwellTest".as_ref()), wide("1".as_ref()), wide(path.as_os_str()));
        let registration = Registration {
            size: size_of::<Registration>() as u32,
            name: name.as_ptr(),
            version: version.as_ptr(),
            root_identity: std::ptr::null(),
            root_identity_length: 0,
            file_identity: std::ptr::null(),
            file_identity_length: 0,
            provider_id: *lockwell_core::OperationId::new_random()
                .to_canonical()
                .as_bytes()
                .first_chunk::<16>()
                .unwrap(),
        };
        let policies = Policies {
            size: size_of::<Policies>() as u32,
            hydration: [2, 0],
            population: [3, 0],
            in_sync: 0,
            hard_link: 0,
            management: 0,
        };
        // SAFETY: every pointer is valid for the call, and the sizes are those of the structs.
        (unsafe { CfRegisterSyncRoot(root.as_ptr(), &registration, &policies, 0) } == 0).then_some(Self(root))
    }
}

impl Drop for SyncRoot {
    fn drop(&mut self) {
        // SAFETY: the path is NUL-terminated.
        unsafe { CfUnregisterSyncRoot(self.0.as_ptr()) };
    }
}

fn to_placeholder(path: &Path) {
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const MARK_IN_SYNC: u32 = 1;
    let file = std::fs::OpenOptions::new().read(true).write(true).custom_flags(BACKUP_SEMANTICS).open(path).unwrap();
    // SAFETY: the handle is open and the identity is 2 readable bytes.
    let result = unsafe {
        CfConvertToPlaceholder(
            file.as_raw_handle().cast(),
            b"id".as_ptr().cast(),
            2,
            MARK_IN_SYNC,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, 0, "{}: {result:#x}", path.display());
}

/// Shows or hides cloud reparse points for this thread, and puts the old mode back.
struct PlaceholderMode(i8);

impl PlaceholderMode {
    fn set(mode: i8) -> Self {
        // SAFETY: changes how this thread sees placeholders, nothing else.
        Self(unsafe { RtlSetThreadPlaceholderCompatibilityMode(mode) })
    }
}

impl Drop for PlaceholderMode {
    fn drop(&mut self) {
        // SAFETY: as in `set`.
        unsafe { RtlSetThreadPlaceholderCompatibilityMode(self.0) };
    }
}

#[test]
fn downloaded_cloud_files_are_ordinary_and_online_only_ones_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("cloud");
    write(&root.join("item").join("sub").join("local.txt"), b"downloaded");
    let Some(_sync_root) = SyncRoot::register(&root) else {
        println!("SKIPPED: this system can't register a cloud folder");
        return;
    };
    for path in ["item/sub/local.txt", "item/sub", "item"] {
        to_placeholder(&root.join(path));
    }
    const DISGUISE: i8 = 1;
    const EXPOSE: i8 = 2;
    let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
    let item = root.join("item");
    // Windows hides cloud reparse points from most programs. Lockwell sees the same either way.
    for mode in [DISGUISE, EXPOSE] {
        let _mode = PlaceholderMode::set(mode);
        for folder in [&item, &item.join("sub")] {
            fsx::ensure_real_dir(folder).unwrap();
        }
        assert_eq!(fsx::lstat(&item.join("sub").join("local.txt")).unwrap().entry_type, EntryType::File);
        let inventory = scan_tree(&item, &policy, &cancel).unwrap().into_inventory().unwrap();
        assert_eq!((inventory.files, inventory.dirs), (1, 1), "mode {mode}");
        assert_eq!(hash_inventory_files(&inventory, &mut NoProgress, &cancel).unwrap().len(), 1);
    }

    let (name, base) = (wide("online.txt".as_ref()), wide(item.as_os_str()));
    let mut online = Placeholder {
        name: name.as_ptr(),
        times: [133_000_000_000_000_000; 4],
        attributes: 0x80,
        size: 5000,
        identity: b"id".as_ptr().cast(),
        identity_length: 2,
        flags: 2,
        result: 0,
        usn: 0,
    };
    let mut done = 0;
    // SAFETY: the names are NUL-terminated, and there's 1 placeholder to make.
    assert_eq!(unsafe { CfCreatePlaceholders(base.as_ptr(), &mut online, 1, 0, &mut done) }, 0);
    for mode in [DISGUISE, EXPOSE] {
        let _mode = PlaceholderMode::set(mode);
        let report = scan_tree(&item, &policy, &cancel).unwrap();
        let online = ScanIssue::CloudPlaceholder { rel: "online.txt".into() };
        assert_eq!(report.blocking, [online], "mode {mode}");
    }
}
