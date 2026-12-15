//! Changes to an original between its hash and its deletion that its size and modification time
//! don't show (audit 2026-12-15, finding 6). None of them may ever be deleted.
mod common;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use common::write;
use lockwell_core::{CancelToken, ErrorCode, NoProgress};
use lockwell_storage::hash::hash_inventory_files;
use lockwell_storage::remove::{remove_entry_verified, remove_file_verified, remove_tree_verified};
use lockwell_storage::scan::{Inventory, ScanPolicy, scan_file, scan_tree};

fn tree(path: &Path) -> Inventory {
    scan_tree(path, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap()
}

fn file(path: &Path) -> Inventory {
    scan_file(path, &ScanPolicy::default(), &CancelToken::new()).unwrap().into_inventory().unwrap()
}

/// Write new content of the same size, then put the old modification time back.
fn rewrite_with_the_old_time(path: &Path) {
    // Past the resolution of the change time.
    std::thread::sleep(Duration::from_millis(30));
    let old = fs::metadata(path).unwrap().modified().unwrap();
    let mut f = OpenOptions::new().write(true).open(path).unwrap();
    f.write_all(b"NEW content 9999").unwrap();
    f.set_modified(old).unwrap();
}

#[test]
fn a_rewrite_that_puts_the_old_time_back_is_never_deleted() {
    let t = tempfile::tempdir().unwrap();
    let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
    let folder = t.path().join("folder");
    write(&folder.join("a.txt"), b"old content 1234");
    write(&folder.join("b.txt"), b"stays the same");
    let verified = tree(&folder);
    if verified.entries.iter().all(|entry| entry.changed.is_none()) {
        println!("SKIPPED: this file system keeps no change time");
        return;
    }
    hash_inventory_files(&verified, &mut NoProgress, &cancel).unwrap();
    rewrite_with_the_old_time(&folder.join("a.txt"));
    let error = remove_tree_verified(&folder, &verified, &policy, &cancel).unwrap_err();
    assert_eq!(error.code, ErrorCode::SourceChanged, "{error}");
    assert!(error.message.contains("a.txt") && error.message.contains("nothing was removed"), "{error}");
    assert!(folder.join("b.txt").exists(), "nothing goes once something changed");

    let single = t.path().join("single.txt");
    write(&single, b"old content 1234");
    let verified = file(&single);
    rewrite_with_the_old_time(&single);
    let error = remove_file_verified(&single, &verified, &policy, &cancel).unwrap_err();
    assert_eq!(error.code, ErrorCode::SourceChanged, "{error}");
    let error = remove_entry_verified(&single, &verified.entries[0]).unwrap_err();
    assert!(lockwell_storage::fsx::is_changed_error(&error), "{error}");
    assert_eq!(fs::read(&single).unwrap(), b"NEW content 9999");
}

#[test]
fn an_untouched_tree_still_goes_after_it_was_hashed() {
    let t = tempfile::tempdir().unwrap();
    let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
    let folder = t.path().join("folder");
    write(&folder.join("sub").join("a.txt"), b"content");
    let verified = tree(&folder);
    hash_inventory_files(&verified, &mut NoProgress, &cancel).unwrap();
    remove_tree_verified(&folder, &verified, &policy, &cancel).unwrap();
    assert!(!folder.exists());
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use lockwell_storage::hash::hash_unused_inventory_files;

    use super::*;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileMappingW(f: *mut c_void, a: *const c_void, p: u32, hi: u32, lo: u32, n: *const u16)
        -> *mut c_void;
        fn MapViewOfFile(m: *mut c_void, access: u32, hi: u32, lo: u32, len: usize) -> *mut c_void;
        fn UnmapViewOfFile(p: *const c_void) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    /// The first bytes of a file mapped for writing, with every handle to it closed.
    struct Mapped(*mut c_void);

    impl Mapped {
        fn new(path: &Path) -> Self {
            const PAGE_READWRITE: u32 = 4;
            const FILE_MAP_WRITE: u32 = 2;
            let f = OpenOptions::new().read(true).write(true).share_mode(7).open(path).unwrap();
            // SAFETY: the file handle is open for both calls, and the size 0 maps the whole file.
            unsafe {
                let mapping = CreateFileMappingW(
                    f.as_raw_handle().cast(),
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    0,
                    std::ptr::null(),
                );
                assert!(!mapping.is_null());
                let view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
                assert!(!view.is_null());
                CloseHandle(mapping);
                Self(view)
            }
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            // SAFETY: the view was mapped by `new` and isn't used again.
            unsafe { UnmapViewOfFile(self.0) };
        }
    }

    #[test]
    fn a_file_mapped_for_writing_is_busy_and_never_deleted() {
        let t = tempfile::tempdir().unwrap();
        let (policy, cancel) = (ScanPolicy::default(), CancelToken::new());
        let folder = t.path().join("folder");
        write(&folder.join("data.bin"), b"old content 1234");
        let verified = tree(&folder);
        let mapped = Mapped::new(&folder.join("data.bin"));
        let error = hash_inventory_files(&verified, &mut NoProgress, &cancel).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        assert!(error.message.contains("data.bin") && error.message.contains("another program"), "{error}");
        let error = remove_tree_verified(&folder, &verified, &policy, &cancel).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        let error = remove_file_verified(&folder.join("data.bin"), &file(&folder.join("data.bin")), &policy, &cancel);
        assert_eq!(error.unwrap_err().code, ErrorCode::ItemBusy);
        assert!(folder.join("data.bin").exists());
        drop(mapped);
        remove_tree_verified(&folder, &verified, &policy, &cancel).unwrap();
    }

    #[test]
    fn a_file_open_for_writing_is_busy_and_one_open_for_reading_only_when_asked() {
        let t = tempfile::tempdir().unwrap();
        let cancel = CancelToken::new();
        let path = t.path().join("open.txt");
        write(&path, b"content");
        let verified = file(&path);
        let writer = OpenOptions::new().write(true).share_mode(7).open(&path).unwrap();
        let error = hash_inventory_files(&verified, &mut NoProgress, &cancel).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        drop(writer);
        let reader = OpenOptions::new().read(true).share_mode(7).open(&path).unwrap();
        hash_inventory_files(&verified, &mut NoProgress, &cancel).unwrap();
        let error = hash_unused_inventory_files(&verified, &mut NoProgress, &cancel).unwrap_err();
        assert_eq!(error.code, ErrorCode::ItemBusy, "{error}");
        drop(reader);
        hash_unused_inventory_files(&verified, &mut NoProgress, &cancel).unwrap();
    }

    /// A scanner that lets go within a second doesn't fail anything.
    #[test]
    fn a_file_held_for_a_moment_is_waited_for() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("scanned.txt");
        write(&path, b"content");
        let verified = file(&path);
        let held = OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        let letting_go = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(held);
        });
        hash_inventory_files(&verified, &mut NoProgress, &CancelToken::new()).unwrap();
        letting_go.join().unwrap();
    }
}
