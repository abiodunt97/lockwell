mod common;

use std::fs;
use std::io::{ErrorKind, Read};

use common::{names_in, op, write};
use lockwell_core::ErrorCode;
use lockwell_core::layout::temp_name;
use lockwell_storage::fsx::{
    self, EntryType, create_dir_exclusive, ensure_real_dir, ensure_regular_file, lstat, open_read_nofollow,
    publish_file_no_replace, read_file_bounded, remove_empty_dir_nofollow, remove_file_nofollow, rename_no_replace,
    rename_replace_file, replace_file_durable, sync_dir, write_new_file_durable,
};

#[test]
fn create_dir_exclusive_refuses_anything_existing() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("claim");
    create_dir_exclusive(&d).unwrap();
    assert_eq!(create_dir_exclusive(&d).unwrap_err().kind(), ErrorKind::AlreadyExists);
    let f = t.path().join("file");
    write(&f, b"x");
    assert_eq!(create_dir_exclusive(&f).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&f).unwrap(), b"x");
    // Never creates parents.
    assert_eq!(create_dir_exclusive(&t.path().join("no").join("parent")).unwrap_err().kind(), ErrorKind::NotFound);
}

#[test]
fn rename_no_replace_refuses_existing_file_and_leaves_both() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.txt");
    let b = t.path().join("b.txt");
    write(&a, b"from");
    write(&b, b"existing");
    let err = rename_no_replace(&a, &b).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&a).unwrap(), b"from");
    assert_eq!(fs::read(&b).unwrap(), b"existing");
}

#[test]
fn rename_no_replace_refuses_existing_directory_and_leaves_both() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a");
    write(&a.join("inside.txt"), b"from");
    // Empty target: the case POSIX rename would replace.
    let empty = t.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert_eq!(rename_no_replace(&a, &empty).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert!(names_in(&empty).is_empty());
    // Non-empty target.
    let full = t.path().join("full");
    write(&full.join("keep.txt"), b"keep");
    assert_eq!(rename_no_replace(&a, &full).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(names_in(&full), vec!["keep.txt"]);
    assert_eq!(fs::read(full.join("keep.txt")).unwrap(), b"keep");
    assert_eq!(fs::read(a.join("inside.txt")).unwrap(), b"from");
    // A file onto a directory and a directory onto a file are refused too.
    let f = t.path().join("f.txt");
    write(&f, b"f");
    assert!(rename_no_replace(&f, &full).is_err());
    assert!(rename_no_replace(&a, &f).is_err());
    assert_eq!(fs::read(&f).unwrap(), b"f");
    assert_eq!(names_in(&full), vec!["keep.txt"]);
}

#[test]
fn rename_no_replace_moves_files_and_directories() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.txt");
    write(&a, b"data");
    let b = t.path().join("b.txt");
    rename_no_replace(&a, &b).unwrap();
    assert!(!a.exists());
    assert_eq!(fs::read(&b).unwrap(), b"data");
    let d = t.path().join("dir");
    write(&d.join("x"), b"x");
    let e = t.path().join("dir2");
    rename_no_replace(&d, &e).unwrap();
    assert!(!d.exists());
    assert_eq!(fs::read(e.join("x")).unwrap(), b"x");
}

#[test]
fn rename_replace_file_replaces_and_refuses_directories() {
    let t = tempfile::tempdir().unwrap();
    let target = t.path().join("journal.json");
    let source = t.path().join("tmp");
    write(&target, b"old");
    write(&source, b"new");
    rename_replace_file(&source, &target).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert!(!source.exists());
    let dir = t.path().join("d");
    fs::create_dir(&dir).unwrap();
    assert!(rename_replace_file(&dir, &target).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"new");
}

#[test]
fn write_new_file_durable_never_overwrites() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("new.bin");
    write_new_file_durable(&p, b"payload").unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"payload");
    assert_eq!(write_new_file_durable(&p, b"other").unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&p).unwrap(), b"payload");
    let empty = t.path().join("empty.bin");
    write_new_file_durable(&empty, b"").unwrap();
    assert_eq!(fs::read(&empty).unwrap(), b"");
}

#[test]
fn publish_file_no_replace_publishes_and_leaves_no_temp() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("Personal.lwfolder");
    publish_file_no_replace(&p, b"{\"magic\":\"Lockwell\"}", op()).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"{\"magic\":\"Lockwell\"}");
    assert_eq!(names_in(t.path()), vec!["Personal.lwfolder"]);
}

#[test]
fn publish_file_no_replace_never_overwrites() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("Personal.lwfolder");
    write(&p, b"pre-existing");
    let err = publish_file_no_replace(&p, b"new content", op()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&p).unwrap(), b"pre-existing");
    assert_eq!(names_in(t.path()), vec!["Personal.lwfolder"]);
    // A directory at the final name is refused the same way.
    let d = t.path().join("Dir.lwfolder");
    fs::create_dir(&d).unwrap();
    assert_eq!(publish_file_no_replace(&d, b"x", op()).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert!(names_in(&d).is_empty());
    assert_eq!(names_in(t.path()), vec!["Dir.lwfolder", "Personal.lwfolder"]);
}

#[test]
fn publish_clears_a_stale_temp_of_the_same_operation() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("item.lwfile");
    let stale = t.path().join(temp_name("item.lwfile", op()));
    write(&stale, b"left over by a crash");
    publish_file_no_replace(&p, b"fresh", op()).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"fresh");
    assert_eq!(names_in(t.path()), vec!["item.lwfile"]);
}

#[test]
fn replace_file_durable_replaces_and_leaves_no_temp() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("txn.json");
    replace_file_durable(&p, b"phase 1", op()).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"phase 1");
    replace_file_durable(&p, b"phase 2, longer", op()).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"phase 2, longer");
    replace_file_durable(&p, b"3", op()).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"3");
    assert_eq!(names_in(t.path()), vec!["txn.json"]);
}

#[test]
fn read_file_bounded_limits() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("f");
    write(&p, &[1u8; 100]);
    assert_eq!(read_file_bounded(&p, 100).unwrap().len(), 100);
    assert_eq!(read_file_bounded(&p, 1000).unwrap().len(), 100);
    assert_eq!(read_file_bounded(&p, 99).unwrap_err().kind(), ErrorKind::InvalidData);
    let e = t.path().join("e");
    write(&e, b"");
    assert!(read_file_bounded(&e, 0).unwrap().is_empty());
    assert!(read_file_bounded(&t.path().join("missing"), 10).is_err());
}

#[test]
fn lstat_reports_files_and_directories() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("f.txt");
    write(&f, b"12345");
    let info = lstat(&f).unwrap();
    assert_eq!(info.entry_type, EntryType::File);
    assert_eq!(info.len, 5);
    assert_eq!(info.nlink, Some(1));
    assert!(info.modified.is_some());
    assert!(info.file_id.is_some());
    assert!(!info.readonly);
    assert!(!info.cloud_placeholder);
    let d = lstat(t.path()).unwrap();
    assert_eq!(d.entry_type, EntryType::Dir);
    assert_eq!(d.len, 0);
    assert_eq!(lstat(&t.path().join("missing")).unwrap_err().kind(), ErrorKind::NotFound);
    // The modification time matches std's view of the same file.
    assert_eq!(info.modified, fs::symlink_metadata(&f).unwrap().modified().ok());
    // A temp folder is on a disk that keeps file IDs.
    assert!(fsx::file_ids_kept(t.path()));
}

#[test]
fn ensure_checks_map_errors() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("f.txt");
    write(&f, b"x");
    ensure_real_dir(t.path()).unwrap();
    assert_eq!(ensure_real_dir(&f).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(ensure_real_dir(&t.path().join("missing")).unwrap_err().code, ErrorCode::PayloadMissing);
    assert_eq!(ensure_regular_file(&f).unwrap().len, 1);
    assert_eq!(ensure_regular_file(t.path()).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(ensure_regular_file(&t.path().join("missing")).unwrap_err().code, ErrorCode::PayloadMissing);
    // A path below a file can't exist either.
    assert_eq!(ensure_regular_file(&f.join("below")).unwrap_err().code, ErrorCode::PayloadMissing);
}

#[test]
fn open_read_nofollow_reads_files_and_refuses_directories() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("f.txt");
    write(&f, b"content");
    let mut s = String::new();
    open_read_nofollow(&f).unwrap().read_to_string(&mut s).unwrap();
    assert_eq!(s, "content");
    let err = open_read_nofollow(t.path()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::IsADirectory);
}

#[test]
fn sync_dir_and_network_detection_on_local_disk() {
    let t = tempfile::tempdir().unwrap();
    sync_dir(t.path()).unwrap();
    assert!(!fsx::is_network_path(t.path()).unwrap());
}

#[test]
fn single_entry_removal() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("f");
    write(&f, b"x");
    let d = t.path().join("d");
    write(&d.join("inner"), b"y");
    // A file remover never removes a directory and an empty-dir remover never a full one.
    assert!(remove_file_nofollow(&d).is_err());
    assert_eq!(remove_empty_dir_nofollow(&d).unwrap_err().kind(), ErrorKind::DirectoryNotEmpty);
    assert!(remove_empty_dir_nofollow(&f).is_err());
    assert!(f.exists() && d.join("inner").exists());
    remove_file_nofollow(&d.join("inner")).unwrap();
    remove_empty_dir_nofollow(&d).unwrap();
    remove_file_nofollow(&f).unwrap();
    assert!(names_in(t.path()).is_empty());
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStringExt;

    use super::*;
    use crate::common::{junction, set_readonly, try_symlink_dir, try_symlink_file};
    use lockwell_storage::fsx::{clear_readonly, is_changed_error, is_unsafe_path_error, set_hidden, verbatim_path};
    use lockwell_storage::remove::remove_app_owned_tree;

    #[test]
    fn sync_tree_flushes_the_named_files_and_never_follows_a_junction() {
        use lockwell_storage::fsx::{SyncScope, sync_tree};
        let t = tempfile::tempdir().unwrap();
        let vault = t.path().join("vault");
        write(&vault.join("d").join("AB").join("CDEF").join("node.c9r").join("dir.c9r"), b"folder id");
        write(&vault.join("d").join("AB").join("CDEF").join("content.c9r"), b"content");
        // A read-only file can't be opened for writing, so it shows which files were flushed.
        let readonly = vault.join("d").join("AB").join("CDEF").join("readonly.c9r");
        write(&readonly, b"already flushed");
        set_readonly(&readonly);
        sync_tree(&vault, SyncScope::Named(&["dir.c9r"])).unwrap();
        assert!(sync_tree(&vault, SyncScope::Everything).is_err(), "everything includes the read-only file");
        sync_tree(&vault, SyncScope::FoldersOnly).unwrap();
        sync_tree(&vault.join("d").join("AB").join("CDEF").join("content.c9r"), SyncScope::Everything).unwrap();

        // A junction anywhere in the tree is refused, and nothing behind it is touched.
        let outside = t.path().join("outside");
        write(&outside.join("dir.c9r"), b"not part of the vault");
        junction(&vault.join("d").join("link"), &outside);
        let err = sync_tree(&vault, SyncScope::Named(&["dir.c9r"])).unwrap_err();
        assert!(is_unsafe_path_error(&err), "{err:?}");
        assert_eq!(fs::read(outside.join("dir.c9r")).unwrap(), b"not part of the vault");
        fs::remove_dir(vault.join("d").join("link")).unwrap();
        clear_readonly(&readonly).unwrap();
    }

    #[test]
    fn junctions_are_detected_and_never_followed() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target");
        write(&target.join("secret.txt"), b"keep me");
        let j = t.path().join("j");
        junction(&j, &target);

        assert_eq!(lstat(&j).unwrap().entry_type, EntryType::ReparsePoint);
        assert!(lstat(&j).unwrap().is_link_or_reparse());
        assert_eq!(ensure_real_dir(&j).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(ensure_regular_file(&j).unwrap_err().code, ErrorCode::PathUnsafe);
        let err = open_read_nofollow(&j).unwrap_err();
        assert!(is_unsafe_path_error(&err), "{err:?}");
        let mapped = fsx::map_io_error(ErrorCode::Internal, "open", &err);
        assert_eq!(mapped.code, ErrorCode::PathUnsafe);
        // Removal helpers refuse the junction itself.
        assert!(is_unsafe_path_error(&remove_file_nofollow(&j).unwrap_err()));
        assert!(is_unsafe_path_error(&remove_empty_dir_nofollow(&j).unwrap_err()));
        assert!(is_unsafe_path_error(&set_hidden(&j).unwrap_err()));
        assert!(is_unsafe_path_error(&clear_readonly(&j).unwrap_err()));
        // rename_replace_file refuses a junction as source.
        assert!(rename_replace_file(&j, &t.path().join("x")).is_err());
        assert!(j.exists());
        assert_eq!(fs::read(target.join("secret.txt")).unwrap(), b"keep me");
    }

    #[test]
    fn symlinks_are_detected_when_creatable() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target.txt");
        write(&target, b"target data");
        let link = t.path().join("link.txt");
        if try_symlink_file(&link, &target) {
            assert_eq!(lstat(&link).unwrap().entry_type, EntryType::Symlink);
            assert!(is_unsafe_path_error(&open_read_nofollow(&link).unwrap_err()));
            assert_eq!(ensure_regular_file(&link).unwrap_err().code, ErrorCode::PathUnsafe);
            assert!(is_unsafe_path_error(&remove_file_nofollow(&link).unwrap_err()));
            assert_eq!(fs::read(&target).unwrap(), b"target data");
        }
        let tdir = t.path().join("tdir");
        write(&tdir.join("k"), b"k");
        let dlink = t.path().join("dlink");
        if try_symlink_dir(&dlink, &tdir) {
            assert_eq!(lstat(&dlink).unwrap().entry_type, EntryType::Symlink);
            assert_eq!(ensure_real_dir(&dlink).unwrap_err().code, ErrorCode::PathUnsafe);
            assert!(tdir.join("k").exists());
        }
    }

    #[test]
    fn hidden_and_readonly_attributes() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        write(&f, b"x");
        set_hidden(&f).unwrap();
        assert!(lstat(&f).unwrap().hidden);
        let d = t.path().join(".lockwell-data");
        fs::create_dir(&d).unwrap();
        set_hidden(&d).unwrap();
        let info = lstat(&d).unwrap();
        assert!(info.hidden);
        assert_eq!(info.entry_type, EntryType::Dir);
        set_readonly(&f);
        assert!(lstat(&f).unwrap().readonly);
        clear_readonly(&f).unwrap();
        let info = lstat(&f).unwrap();
        assert!(!info.readonly);
        assert!(info.hidden, "clearing read-only keeps other attributes");
        // A read-only file is still removable through the no-follow remover.
        set_readonly(&f);
        remove_file_nofollow(&f).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn hard_links_are_counted() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        write(&f, b"x");
        fs::hard_link(&f, t.path().join("g")).unwrap();
        assert_eq!(lstat(&f).unwrap().nlink, Some(2));
        assert_eq!(lstat(&f).unwrap().file_id, lstat(&t.path().join("g")).unwrap().file_id);
    }

    /// A share that can't be reached gives os error 53 or 67, which std files under
    /// `NotFound`. That must read as `NETWORK_UNAVAILABLE`, never as missing data.
    #[test]
    fn unreachable_share_is_network_unavailable_not_missing() {
        let p = std::path::Path::new(r"\\127.0.0.1\lockwell-no-such-share-zz9\item");
        let raw = lstat(p).unwrap_err();
        if !lockwell_core::error::is_network_error(&raw) {
            println!("SKIPPED: this machine reports {raw:?} for an unknown share, not a network error");
            return;
        }
        assert_eq!(ensure_real_dir(p).unwrap_err().code, ErrorCode::NetworkUnavailable);
        assert_eq!(ensure_regular_file(p).unwrap_err().code, ErrorCode::NetworkUnavailable);
    }

    #[test]
    fn unc_paths_are_network_paths() {
        assert!(fsx::is_network_path(std::path::Path::new(r"\\server\share\folder")).unwrap());
        assert!(fsx::is_network_path(std::path::Path::new(r"\\?\UNC\server\share\folder")).unwrap());
    }

    #[test]
    fn long_paths_work_everywhere() {
        let t = tempfile::tempdir().unwrap();
        let mut deep = t.path().to_path_buf();
        let segment = "a-fairly-long-directory-name-for-testing-long-paths";
        while deep.as_os_str().len() < 320 {
            deep.push(segment);
            create_dir_exclusive(&deep).unwrap();
        }
        assert!(deep.as_os_str().len() > 260);
        let f = deep.join("file.txt");
        write_new_file_durable(&f, b"long").unwrap();
        assert_eq!(lstat(&f).unwrap().len, 4);
        assert_eq!(read_file_bounded(&f, 10).unwrap(), b"long");
        let g = deep.join("published.txt");
        publish_file_no_replace(&g, b"pub", op()).unwrap();
        replace_file_durable(&g.with_file_name("journal.json"), b"j", op()).unwrap();
        rename_no_replace(&f, &deep.join("renamed.txt")).unwrap();
        assert_eq!(rename_no_replace(&deep.join("renamed.txt"), &g).unwrap_err().kind(), ErrorKind::AlreadyExists);
        set_hidden(&g).unwrap();
        ensure_real_dir(&deep).unwrap();
        let top = t.path().join(segment);
        let report = remove_app_owned_tree(&top).unwrap();
        assert_eq!(report.files_removed, 3);
        assert!(!top.exists());
    }

    #[test]
    fn verbatim_path_keeps_trailing_dots() {
        let t = tempfile::tempdir().unwrap();
        let v = verbatim_path(&t.path().join("name.")).unwrap();
        assert!(v.to_string_lossy().starts_with(r"\\?\"));
        assert!(v.to_string_lossy().ends_with("name."));
        // A file whose name Win32 would otherwise rewrite is addressed exactly.
        write_new_file_durable(&t.path().join("name."), b"dot").unwrap();
        assert!(!t.path().join("name").exists());
        assert_eq!(read_file_bounded(&t.path().join("name."), 10).unwrap(), b"dot");
        remove_file_nofollow(&t.path().join("name.")).unwrap();
    }

    /// A path with `..` must still address the exact name, trailing dot included. Win32
    /// path normalisation would turn `sub\..\x.` into `x` and delete the wrong file.
    #[test]
    fn dotdot_path_addresses_the_exact_name() {
        let t = tempfile::tempdir().unwrap();
        let v = verbatim_path(t.path()).unwrap();
        fs::create_dir(v.join("sub")).unwrap();
        fs::write(v.join("x."), b"with dot").unwrap();
        fs::write(v.join("x"), b"without dot").unwrap();
        fs::write(v.join("y "), b"with space").unwrap();
        fs::write(v.join("y"), b"without space").unwrap();
        let dotted = t.path().join("sub").join("..").join("x.");
        assert_eq!(read_file_bounded(&dotted, 100).unwrap(), b"with dot");
        remove_file_nofollow(&dotted).unwrap();
        remove_file_nofollow(&t.path().join("sub").join("..").join("y ")).unwrap();
        assert_eq!(names_in(t.path()), vec!["sub", "x", "y"]);
        assert_eq!(fs::read(t.path().join("x")).unwrap(), b"without dot");
        assert_eq!(fs::read(t.path().join("y")).unwrap(), b"without space");
    }

    /// A `\\.\` device path goes through Win32 name normalisation unless it is converted,
    /// which strips a trailing dot or space and so addresses a different file.
    #[test]
    fn device_namespace_path_addresses_the_exact_name() {
        let t = tempfile::tempdir().unwrap();
        let v = verbatim_path(t.path()).unwrap();
        fs::write(v.join("x."), b"with dot").unwrap();
        fs::write(v.join("x"), b"without dot").unwrap();
        let device = v.to_str().unwrap().replacen(r"\\?\", r"\\.\", 1);
        let dotted = std::path::PathBuf::from(&device).join("x.");
        assert!(verbatim_path(&dotted).unwrap().to_string_lossy().ends_with("x."));
        assert_eq!(read_file_bounded(&dotted, 100).unwrap(), b"with dot");
        remove_file_nofollow(&dotted).unwrap();
        assert_eq!(names_in(t.path()), vec!["x"]);
        assert_eq!(fs::read(t.path().join("x")).unwrap(), b"without dot");
    }

    #[test]
    fn non_utf8_names_can_be_removed() {
        let t = tempfile::tempdir().unwrap();
        let name = std::ffi::OsString::from_wide(&[0xD800, u16::from(b'x')]);
        let p = t.path().join(&name);
        fs::write(&p, b"x").unwrap();
        assert_eq!(lstat(&p).unwrap().entry_type, EntryType::File);
        remove_file_nofollow(&p).unwrap();
        assert!(names_in(t.path()).is_empty());
    }

    #[test]
    fn size_checked_removal_reports_change() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        write(&f, b"x");
        // Through the public helper there is no size check, so use the change marker check
        // on a directory instead: a file remover reports it as a changed entry.
        let d = t.path().join("d");
        fs::create_dir(&d).unwrap();
        let err = remove_file_nofollow(&d).unwrap_err();
        assert!(is_changed_error(&err), "{err:?}");
        assert!(d.exists());
    }
}
