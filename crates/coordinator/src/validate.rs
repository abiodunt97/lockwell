//! Field validation for coordination records.
//!
//! Every text field written to or read from shared storage goes through these checks, so
//! a record from another client (or from someone editing the share by hand) can't carry
//! control characters, display spoofing characters or unbounded strings into messages.

/// Longest device label, in Unicode scalar values.
pub const MAX_DEVICE_LABEL_CHARS: usize = 64;
/// Longest operation phase name, in ASCII characters.
pub const MAX_PHASE_CHARS: usize = 64;
/// Longest app version string, in ASCII characters.
pub const MAX_APP_VERSION_CHARS: usize = 64;

/// Check a user-chosen device label: 1 to 64 characters, no control characters, no
/// invisible or bidirectional formatting characters, no leading or trailing whitespace.
/// The label is never trimmed or changed. It's shown to people on other devices, so it
/// must not be able to disguise itself.
pub fn validate_device_label(label: &str) -> Result<(), String> {
    if label.is_empty() {
        return Err("device label is empty".into());
    }
    if label.chars().count() > MAX_DEVICE_LABEL_CHARS {
        return Err(format!("device label is longer than {MAX_DEVICE_LABEL_CHARS} characters"));
    }
    if label.starts_with(char::is_whitespace) || label.ends_with(char::is_whitespace) {
        return Err("device label starts or ends with whitespace".into());
    }
    if label.chars().any(is_disallowed_display_char) {
        return Err("device label contains a control or invisible formatting character".into());
    }
    Ok(())
}

/// True for a character that text shown to people on other devices must not hold: control
/// characters, and the invisible and bidirectional formatting characters that can make text
/// look like something else. Device labels and password reminders use it.
pub fn is_disallowed_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Zero width characters and directional marks.
            '\u{200B}'..='\u{200F}'
            // Line and paragraph separators, bidirectional embeddings and overrides.
            | '\u{2028}'..='\u{202E}'
            // Word joiner, invisible operators, bidirectional isolates.
            | '\u{2060}'..='\u{2069}'
            // Byte order mark and interlinear annotation controls.
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
        )
}

/// Check an operation phase name: 1 to 64 characters of `A-Z a-z 0-9 _ -`.
pub fn validate_phase(phase: &str) -> Result<(), String> {
    if phase.is_empty() {
        return Err("phase is empty".into());
    }
    if phase.len() > MAX_PHASE_CHARS {
        return Err(format!("phase is longer than {MAX_PHASE_CHARS} characters"));
    }
    if !phase.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("phase may only contain letters, digits, '_' and '-'".into());
    }
    Ok(())
}

/// Check an app version string: 1 to 64 characters of `A-Z a-z 0-9 . + -`.
pub fn validate_app_version(version: &str) -> Result<(), String> {
    if version.is_empty() {
        return Err("app version is empty".into());
    }
    if version.len() > MAX_APP_VERSION_CHARS {
        return Err(format!("app version is longer than {MAX_APP_VERSION_CHARS} characters"));
    }
    if !version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')) {
        return Err("app version may only contain letters, digits, '.', '+' and '-'".into());
    }
    Ok(())
}

/// Make an untrusted diagnostic string safe to put in an error message: printable ASCII
/// only (everything else becomes `?`), at most 160 characters.
pub(crate) fn sanitize(text: &str) -> String {
    const MAX: usize = 160;
    let mut out: String = text.chars().take(MAX).map(|c| if (' '..='~').contains(&c) { c } else { '?' }).collect();
    if text.chars().count() > MAX {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_labels() {
        assert!(validate_device_label("Office laptop").is_ok());
        assert!(validate_device_label("Büro-PC 2").is_ok());
        assert!(validate_device_label(&"x".repeat(64)).is_ok());
        assert!(validate_device_label(&"é".repeat(64)).is_ok());
        assert!(validate_device_label("").is_err());
        assert!(validate_device_label(&"x".repeat(65)).is_err());
        assert!(validate_device_label(" leading").is_err());
        assert!(validate_device_label("trailing ").is_err());
        assert!(validate_device_label("tab\there").is_err());
        assert!(validate_device_label("new\nline").is_err());
        assert!(validate_device_label("evil\u{202E}txt.exe").is_err());
        assert!(validate_device_label("zero\u{200B}width").is_err());
        assert!(validate_device_label("\u{FEFF}bom").is_err());
    }

    #[test]
    fn phases() {
        for ok in ["copying", "retire-original", "commit_2", "A", &"a".repeat(64)] {
            assert!(validate_phase(ok).is_ok(), "{ok}");
        }
        for bad in ["", "has space", "slash/no", "dot.no", "ünï", "semi;colon", &"a".repeat(65), "new\nline"] {
            assert!(validate_phase(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn app_versions() {
        assert!(validate_app_version(lockwell_core::APP_VERSION).is_ok());
        assert!(validate_app_version("1.2.3-beta.1+build.5").is_ok());
        assert!(validate_app_version("").is_err());
        assert!(validate_app_version("1.0 beta").is_err());
        assert!(validate_app_version(&"1".repeat(65)).is_err());
    }

    #[test]
    fn sanitize_strips_and_bounds() {
        assert_eq!(sanitize("ok text"), "ok text");
        assert_eq!(sanitize("a\u{202E}b\nc"), "a?b?c");
        let long = "z".repeat(500);
        let s = sanitize(&long);
        assert!(s.len() <= 163);
        assert!(s.ends_with("..."));
    }
}
