//! Password handling (plan section 4.2).
//!
//! [`Secret`] holds UTF-8 password bytes in a buffer that is zeroised on drop. It does not
//! implement `Clone`, `Display`, `Serialize` or `Deserialize`, and its `Debug` output is
//! redacted. Managed runtimes and the OS may keep transient copies elsewhere, so no claim
//! of perfect memory erasure is made.
//!
//! Unicode normalisation: the engine worker normalises passwords to NFC before use, the
//! same way the upstream Cryptomator desktop password field does. This crate never stores a
//! normalised copy. [`Secret::same_after_nfc`] compares 2 passwords the way the worker sees
//! them, one character at a time.

use std::fmt;

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Proposed minimum length for new passwords, in Unicode scalar values.
pub const NEW_PASSWORD_MIN_CHARS: usize = 12;
/// Documented upper input bound, in UTF-8 bytes.
pub const PASSWORD_MAX_BYTES: usize = 1024;

pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Take ownership of a `String` without copying its buffer.
    pub fn from_string(s: String) -> Self {
        Self(Zeroizing::new(s.into_bytes()))
    }

    /// Take ownership of raw bytes. Fails (and wipes the bytes) if they aren't UTF-8.
    pub fn from_utf8_bytes(mut bytes: Vec<u8>) -> Result<Self, PasswordProblem> {
        if std::str::from_utf8(&bytes).is_err() {
            bytes.zeroize();
            return Err(PasswordProblem::InvalidUtf8);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Borrow the password bytes. Callers must not copy them into unprotected storage.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Borrow the password as text. Always valid UTF-8 by construction.
    pub fn expose_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("Secret holds UTF-8 by construction")
    }

    pub fn len_bytes(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn char_count(&self) -> usize {
        self.expose_str().chars().count()
    }

    /// Characters after Unicode NFC normalisation, as the worker counts the password it
    /// derives the key from: "e" typed with a combining accent is 1 character, as "é" is.
    /// Counted 1 character at a time, never collected into a buffer.
    pub fn nfc_char_count(&self) -> usize {
        use unicode_normalization::UnicodeNormalization;
        self.expose_str().nfc().count()
    }

    /// Constant time equality, used for the new password confirmation check.
    pub fn ct_eq(&self, other: &Secret) -> bool {
        let a = self.expose_bytes();
        let b = other.expose_bytes();
        let mut diff = 0u8;
        let n = a.len().max(b.len());
        for i in 0..n {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            diff |= x ^ y;
        }
        diff == 0 && a.len() == b.len()
    }

    /// True when both passwords are the same text after Unicode NFC normalisation, which is
    /// how the engine worker uses them. Two passwords that differ only in how an accented
    /// letter is encoded open the same key, so a password change between them changes
    /// nothing. The normalised forms are compared one character at a time and never stored
    /// (the normaliser keeps a few characters of combining marks in a small buffer).
    pub fn same_after_nfc(&self, other: &Secret) -> bool {
        use unicode_normalization::UnicodeNormalization;
        self.expose_str().nfc().eq(other.expose_str().nfc())
    }

    /// Explicit duplication. Prefer moving a `Secret`. Each copy is zeroised on drop.
    pub fn duplicate(&self) -> Secret {
        Secret(Zeroizing::new(self.0.to_vec()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasswordProblem {
    #[error("the password is empty")]
    Empty,
    #[error("the password must have at least {min} characters")]
    TooShort { min: usize },
    #[error("the password is longer than {max_bytes} bytes")]
    TooLong { max_bytes: usize },
    #[error("the password contains a NUL character")]
    ContainsNul,
    #[error("the passwords don't match")]
    Mismatch,
    #[error("the password isn't valid text")]
    InvalidUtf8,
}

/// Policy for a new password chosen by the user: confirmation must match, not empty, at
/// least [`NEW_PASSWORD_MIN_CHARS`] characters after Unicode NFC normalisation (what the
/// worker derives the key from, so an accent typed as a separate combining mark doesn't
/// count twice), at most [`PASSWORD_MAX_BYTES`] bytes, no NUL. Spaces and Unicode are
/// allowed. Nothing is trimmed or truncated. No forced character categories.
pub fn validate_new_password(password: &Secret, confirmation: &Secret) -> Result<(), PasswordProblem> {
    validate_common(password)?;
    if password.nfc_char_count() < NEW_PASSWORD_MIN_CHARS {
        return Err(PasswordProblem::TooShort { min: NEW_PASSWORD_MIN_CHARS });
    }
    if !password.ct_eq(confirmation) {
        return Err(PasswordProblem::Mismatch);
    }
    Ok(())
}

/// Policy for an existing password typed to unlock: only structural limits. Existing and
/// imported items follow the engine's format, not the new-password policy.
pub fn validate_existing_password(password: &Secret) -> Result<(), PasswordProblem> {
    validate_common(password)
}

fn validate_common(password: &Secret) -> Result<(), PasswordProblem> {
    if password.is_empty() {
        return Err(PasswordProblem::Empty);
    }
    if password.len_bytes() > PASSWORD_MAX_BYTES {
        return Err(PasswordProblem::TooLong { max_bytes: PASSWORD_MAX_BYTES });
    }
    if password.expose_bytes().contains(&0) {
        return Err(PasswordProblem::ContainsNul);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Secret {
        Secret::from_string(v.to_string())
    }

    #[test]
    fn debug_is_redacted() {
        let secret = s("correct horse battery staple");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "Secret([REDACTED])");
        assert!(!dbg.contains("horse"));
    }

    #[test]
    fn new_password_policy() {
        assert_eq!(validate_new_password(&s(""), &s("")), Err(PasswordProblem::Empty));
        assert_eq!(
            validate_new_password(&s("short"), &s("short")),
            Err(PasswordProblem::TooShort { min: NEW_PASSWORD_MIN_CHARS })
        );
        assert_eq!(
            validate_new_password(&s("long enough pass"), &s("long enough pasz")),
            Err(PasswordProblem::Mismatch)
        );
        assert!(validate_new_password(&s("  spaces count  "), &s("  spaces count  ")).is_ok());
        assert!(validate_new_password(&s("ÜñíçødéÜñíçødé"), &s("ÜñíçødéÜñíçødé")).is_ok());
        let max = "a".repeat(PASSWORD_MAX_BYTES);
        assert!(validate_new_password(&s(&max), &s(&max)).is_ok());
        let over = "a".repeat(PASSWORD_MAX_BYTES + 1);
        assert_eq!(
            validate_new_password(&s(&over), &s(&over)),
            Err(PasswordProblem::TooLong { max_bytes: PASSWORD_MAX_BYTES })
        );
        assert_eq!(
            validate_new_password(&s("abcdefghijk\0l"), &s("abcdefghijk\0l")),
            Err(PasswordProblem::ContainsNul)
        );
    }

    /// 6 accented letters typed as a base letter plus a combining accent are 12 code points
    /// but 6 characters after NFC, which is what the worker derives the key from.
    #[test]
    fn the_minimum_is_counted_after_nfc() {
        let decomposed = "e\u{301}".repeat(6);
        assert_eq!(decomposed.chars().count(), NEW_PASSWORD_MIN_CHARS);
        assert_eq!(
            validate_new_password(&s(&decomposed), &s(&decomposed)),
            Err(PasswordProblem::TooShort { min: NEW_PASSWORD_MIN_CHARS })
        );
        let twelve = "e\u{301}".repeat(12);
        assert!(validate_new_password(&s(&twelve), &s(&twelve)).is_ok());
        // A combining mark with no composed form still counts as its own character.
        let marks = "q\u{301}".repeat(6);
        assert!(validate_new_password(&s(&marks), &s(&marks)).is_ok());
    }

    #[test]
    fn sixty_four_characters_supported() {
        let pw = "é".repeat(64);
        assert!(validate_new_password(&s(&pw), &s(&pw)).is_ok());
    }

    #[test]
    fn existing_password_policy_is_structural_only() {
        assert!(validate_existing_password(&s("short")).is_ok());
        assert_eq!(validate_existing_password(&s("")), Err(PasswordProblem::Empty));
    }

    #[test]
    fn invalid_utf8_rejected() {
        assert_eq!(Secret::from_utf8_bytes(vec![0xff, 0xfe]).unwrap_err(), PasswordProblem::InvalidUtf8);
    }

    #[test]
    fn same_after_nfc_compares_what_the_worker_uses() {
        // "é" as one code point and as "e" plus a combining accent.
        assert!(s("caf\u{e9} password 1").same_after_nfc(&s("cafe\u{301} password 1")));
        assert!(!s("caf\u{e9} password 1").ct_eq(&s("cafe\u{301} password 1")));
        assert!(s("same").same_after_nfc(&s("same")));
        assert!(!s("same").same_after_nfc(&s("same ")));
        assert!(!s("caf\u{e9}").same_after_nfc(&s("cafe")));
    }

    #[test]
    fn ct_eq_handles_lengths() {
        assert!(s("abc").ct_eq(&s("abc")));
        assert!(!s("abc").ct_eq(&s("abcd")));
        assert!(!s("abcd").ct_eq(&s("abc")));
        assert!(!s("").ct_eq(&s("a")));
    }
}
