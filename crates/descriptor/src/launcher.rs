//! Launcher path classification. Pure path logic, no I/O.

use std::path::{Path, PathBuf};

use lockwell_core::layout::is_reserved_name;
use lockwell_core::{ErrorCode, ItemKind, LwError, LwResult};
use lockwell_storage::names::check_portable_name;

/// A path that names a launcher file, split into the parts Lockwell uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherPath {
    /// The launcher path: `parent` joined with `file_name` (or the bare file name when the
    /// given path had no parent). A trailing separator in the input is dropped.
    pub path: PathBuf,
    /// The directory that holds the launcher and the reserved data root. `.` when the given
    /// path was a bare file name. Relative paths resolve against the current directory at
    /// the time of each file system call.
    pub parent: PathBuf,
    /// The launcher's file name, for example `Passport.pdf.lwfile`.
    pub file_name: String,
    /// The file name without its last extension, for example `Passport.pdf`. This is the
    /// item's display name. It's stored nowhere else.
    pub display_name: String,
    /// Kind named by the extension (ASCII case-insensitive).
    pub kind: ItemKind,
}

fn invalid(message: impl Into<String>) -> LwError {
    LwError::new(ErrorCode::InvalidDescriptor, message)
}

/// Classify `path` as a launcher. No file system access.
///
/// Rules, all failing with `INVALID_DESCRIPTOR`:
///
/// * the path ends in a file name (not `..`, not a root) that is valid Unicode
/// * the last extension is `lwfolder` or `lwfile`, ASCII case-insensitive
/// * the display name (the name before the last dot) isn't empty
/// * the file name and the display name are portable names
///   ([`check_portable_name`]): no `:` (an NTFS stream on Windows), no `< > " | ? *`, no
///   control characters, no trailing dot or space, not a Windows device name, at most 255
///   units. A launcher must open on every platform, and the display name is what a
///   restored item is called
/// * neither the file name nor the display name is reserved
///   ([`lockwell_core::layout::is_reserved_name`])
pub fn classify(path: &Path) -> LwResult<LauncherPath> {
    let shown = path.display();
    let name = path.file_name().ok_or_else(|| invalid(format!("{shown} doesn't end in a file name")))?;
    let file_name = name.to_str().ok_or_else(|| invalid(format!("{shown}: the launcher name isn't valid Unicode")))?;
    let not_launcher = || invalid(format!("{shown} isn't a launcher: the extension must be .lwfolder or .lwfile"));
    let (stem, ext) = file_name.rsplit_once('.').ok_or_else(not_launcher)?;
    let kind = ItemKind::from_extension(ext).ok_or_else(not_launcher)?;
    if stem.is_empty() {
        return Err(invalid(format!("{shown}: the launcher has no name before the extension")));
    }
    check_portable_name(file_name)
        .map_err(|p| invalid(format!("{shown}: the launcher name isn't allowed because it {}", describe(&p))))?;
    check_portable_name(stem)
        .map_err(|p| invalid(format!("{shown}: the display name isn't allowed because it {}", describe(&p))))?;
    if is_reserved_name(file_name) || is_reserved_name(stem) {
        return Err(invalid(format!("{shown}: the launcher uses a name reserved for Lockwell")));
    }
    let (parent, full) = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => (parent.to_path_buf(), parent.join(file_name)),
        None => (PathBuf::from("."), PathBuf::from(file_name)),
    };
    Ok(LauncherPath { path: full, parent, file_name: file_name.to_owned(), display_name: stem.to_owned(), kind })
}

/// [`lockwell_storage::names::NameProblem`] as a clause that follows "because it".
pub(crate) fn describe(problem: &lockwell_storage::names::NameProblem) -> String {
    use lockwell_storage::names::NameProblem as P;
    match problem {
        P::Empty => "is empty".to_owned(),
        P::DotOrDotDot => "is '.' or '..'".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(path: &str) -> ErrorCode {
        classify(Path::new(path)).unwrap_err().code
    }

    #[test]
    fn bare_name_gets_dot_parent() {
        let l = classify(Path::new("Personal.lwfolder")).unwrap();
        assert_eq!(l.parent, Path::new("."));
        assert_eq!(l.path, Path::new("Personal.lwfolder"));
        assert_eq!(l.display_name, "Personal");
        assert_eq!(l.kind, ItemKind::Directory);
    }

    #[test]
    fn last_extension_only() {
        let l = classify(Path::new("share/Passport.pdf.lwfile")).unwrap();
        assert_eq!(l.kind, ItemKind::File);
        assert_eq!(l.display_name, "Passport.pdf");
        assert_eq!(l.file_name, "Passport.pdf.lwfile");
        assert_eq!(l.parent, Path::new("share"));
        assert_eq!(code("share/Personal.lwfolder.bak"), ErrorCode::InvalidDescriptor);
    }

    #[test]
    fn rejects_bad_names() {
        for bad in [
            "share/.lwfolder",
            "share/..lwfolder",
            "share/....lwfolder",
            "share/Personal",
            "share/Personal.txt",
            "share/Personal.lwfolder ",
            "share/Personal.lwfolder.",
            "share/a:b.lwfolder",
            "share/Personal .lwfolder",
            "share/CON.lwfolder",
            "share/x?.lwfolder",
            "share/tab\there.lwfolder",
            "share/.lockwell-data.lwfolder",
            "share/x.lockwell-retired-11111111-2222-4333-8444-555555555555.lwfolder",
            "share/x.LOCKWELL-TMP-y.lwfile",
            "..",
            "/",
        ] {
            assert_eq!(code(bad), ErrorCode::InvalidDescriptor, "accepted {bad:?}");
        }
    }

    #[test]
    fn rejects_overlong_names() {
        let long = format!("share/{}.lwfolder", "a".repeat(250));
        assert_eq!(code(&long), ErrorCode::InvalidDescriptor);
        let ok = format!("share/{}.lwfolder", "a".repeat(240));
        assert!(classify(Path::new(&ok)).is_ok());
    }
}
