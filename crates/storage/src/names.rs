//! Cross-platform name rules. A protected item must open on Windows, macOS and Linux, so
//! every name inside it must be valid on all three.

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NameProblem {
    #[error("empty name")]
    Empty,
    #[error("'.' or '..'")]
    DotOrDotDot,
    #[error("contains a path separator")]
    ContainsSeparator,
    #[error("contains the character {0:?}, which Windows doesn't allow")]
    InvalidChar(char),
    #[error("contains a control character")]
    ControlChar,
    #[error("ends with a dot or a space, which Windows doesn't allow")]
    TrailingDotOrSpace,
    #[error("is a reserved Windows device name")]
    WindowsReservedName,
    #[error("is longer than 255 characters")]
    TooLong,
}

/// Longest name in UTF-16 units (NTFS, SMB) and in UTF-8 bytes (ext4, APFS).
pub const MAX_NAME_UNITS: usize = 255;

const WINDOWS_INVALID: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

/// Check that `name` is a single component valid on Windows, macOS and Linux:
/// not empty, not `.` or `..`, no `/` or `\`, none of `< > : " | ? *`, no control
/// characters (U+0000 to U+001F), no trailing dot or space, not a Windows device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0`-`COM9`, `LPT0`-`LPT9`, also with
/// superscript digits and with any extension, case-insensitive), at most 255 UTF-16 units and
/// 255 UTF-8 bytes.
///
/// The length limits apply to the name as given and to its NFC form, because the vault
/// stores NFC names.
pub fn check_portable_name(name: &str) -> Result<(), NameProblem> {
    if name.is_empty() {
        return Err(NameProblem::Empty);
    }
    if name == "." || name == ".." {
        return Err(NameProblem::DotOrDotDot);
    }
    for c in name.chars() {
        if c == '/' || c == '\\' {
            return Err(NameProblem::ContainsSeparator);
        }
        if c <= '\u{1F}' {
            return Err(NameProblem::ControlChar);
        }
        if WINDOWS_INVALID.contains(&c) {
            return Err(NameProblem::InvalidChar(c));
        }
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(NameProblem::TrailingDotOrSpace);
    }
    if is_windows_device_name(name) {
        return Err(NameProblem::WindowsReservedName);
    }
    if too_long(name) || too_long(&nfc(name)) {
        return Err(NameProblem::TooLong);
    }
    Ok(())
}

fn too_long(name: &str) -> bool {
    name.len() > MAX_NAME_UNITS || name.encode_utf16().count() > MAX_NAME_UNITS
}

/// True for `CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9` and the `COM`/`LPT`
/// forms with superscript 1, 2 or 3, in any case and with any extension. Windows looks at
/// the part before the first dot, ignoring trailing spaces, so `con .txt` counts too.
/// `CONIN$` and `CONOUT$` open the console's input and output, so a file restored on Windows
/// under either name couldn't be opened as a file. They follow the same rule.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].iter().any(|r| stem.eq_ignore_ascii_case(r)) {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let (Some(digit), None) = (chars.next(), chars.next()) else {
        return false;
    };
    (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
        && (digit.is_ascii_digit() || matches!(digit, '\u{B9}' | '\u{B2}' | '\u{B3}'))
}

/// Unicode NFC form of a name.
pub fn nfc(name: &str) -> String {
    name.nfc().collect()
}

/// Key for collision detection inside one directory: NFC, then lowercase. Two names with
/// the same key can't coexist on a case-insensitive or normalising filesystem.
///
/// The lowercased form is normalised to NFC once more, so the key is stable when applied
/// to its own output (`collision_key(&collision_key(x)) == collision_key(x)`).
pub fn collision_key(name: &str) -> String {
    nfc(&nfc(name).to_lowercase())
}

/// A second, wider collision key: NFC, uppercase, then lowercase. It also matches pairs
/// that file systems with full case folding treat as one name (for example `ı` and `i`,
/// or `ß` and `ss`). The scanner blocks a pair when either key matches.
pub(crate) fn fold_key(name: &str) -> String {
    nfc(&nfc(name).to_uppercase().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_key_catches_full_case_folding() {
        assert_eq!(fold_key("Stra\u{df}e"), fold_key("STRASSE"));
        assert_eq!(fold_key("\u{131}"), fold_key("i"));
        assert_ne!(collision_key("\u{131}"), collision_key("i"));
    }

    #[test]
    fn device_name_stem_rules() {
        assert!(is_windows_device_name("con .txt"));
        assert!(is_windows_device_name("Com\u{B2}.tar.gz"));
        assert!(!is_windows_device_name("COM10"));
        assert!(!is_windows_device_name("CONSOLE"));
        assert!(!is_windows_device_name("xCON"));
        assert!(!is_windows_device_name("LPT"));
        assert!(is_windows_device_name("CONIN$"));
        assert!(is_windows_device_name("conout$ .log"));
        assert!(!is_windows_device_name("CONIN"));
        assert!(!is_windows_device_name("CONOUT$x"));
    }
}
