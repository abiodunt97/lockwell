//! Where the CLI gets passwords: the terminal (hidden input) or, with `--password-stdin`,
//! standard input.
//!
//! On standard input every password is 1 line, in the order the prompts would appear. Only
//! 1 trailing line ending (`\n` or `\r\n`) is removed. Nothing else is trimmed, so spaces,
//! tabs and a lone `\r` inside a line are part of the password. A line must be UTF-8, at
//! most [`PASSWORD_MAX_BYTES`] bytes before its line ending, and must not start with a
//! UTF-8 byte order mark (some shells add one to piped text, and it's refused rather than
//! silently made part of the password). Passwords never come from arguments or
//! environment variables.
//!
//! The line is read straight into a wiped buffer. The standard library keeps its own
//! buffer for standard input, which isn't wiped. That's a known limitation.
//!
//! A refused line fails closed with `INVALID_SELECTION` (exit code 1), shown with an action
//! about the password input instead of the code's general action, which is about picking
//! a folder.
//!
//! The terminal prompt needs a console a person can type into. Without one (a program
//! started without a console window, for example), waiting would never end, so it fails at
//! once with `DEPENDENCY_MISSING` and points to the Lockwell desktop app, which has its
//! own password prompt, or to `--password-stdin`.

use std::io::{BufRead, Read};

use lockwell_core::secret::PASSWORD_MAX_BYTES;
use lockwell_core::{ErrorCode, LwError, Secret};
use zeroize::Zeroizing;

use crate::Failure;

/// Longest line read for 1 password: the password plus `\r\n`.
const LINE_LIMIT: usize = PASSWORD_MAX_BYTES + 2;
/// The UTF-8 encoding of U+FEFF, the byte order mark.
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

/// Shown for a password line that starts with a byte order mark.
pub const BOM_ACTION: &str = "The password input starts with a byte order mark (BOM), which isn't part of a \
password. Send the passwords as UTF-8 text without a byte order mark.";
/// Shown for a password line that is too long or isn't UTF-8 text.
pub const LINE_ACTION: &str = "Send each password as 1 line of UTF-8 text on standard input.";
/// Shown when there's no console to ask for a password in.
pub const NO_CONSOLE_ACTION: &str = "There's no console window to type a password in. Open the item with the \
Lockwell desktop app (lockwell-desktop.exe), run lockwell in a terminal window, or send the password on \
standard input with --password-stdin.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    Terminal,
    Stdin,
}

impl PasswordSource {
    /// Read 1 password. `label` is the terminal prompt. Standard input shows no prompt.
    pub fn read(self, label: &str) -> Result<Secret, Failure> {
        match self {
            PasswordSource::Terminal => {
                if !console_reachable() {
                    return Err(Failure::with_action(
                        LwError::new(
                            ErrorCode::DependencyMissing,
                            "there's no console window to ask for the password in, and --password-stdin isn't set",
                        ),
                        NO_CONSOLE_ACTION,
                    ));
                }
                rpassword::prompt_password(label).map(Secret::from_string).map_err(|error| {
                    LwError::from_io(ErrorCode::Cancelled, "reading a password from the terminal", &error).into()
                })
            }
            PasswordSource::Stdin => read_password_line(&mut std::io::stdin().lock()),
        }
    }
}

/// True when a person can answer a terminal prompt. On Windows that needs a console
/// window: a process started without one (`CREATE_NO_WINDOW`) still has a hidden console,
/// and a prompt there would wait for input nobody can type. Elsewhere it needs the
/// controlling terminal, which the prompt reads from.
pub(crate) fn console_reachable() -> bool {
    #[cfg(windows)]
    {
        // SAFETY: GetConsoleWindow has no preconditions. It only returns a window handle,
        // which is compared with null and never used.
        !unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() }.is_null()
    }
    #[cfg(not(windows))]
    {
        std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").is_ok()
    }
}

/// Remove 1 trailing `\n` or `\r\n`, nothing else.
pub fn strip_line_ending(line: &mut Vec<u8>) {
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
}

/// Read the next password line from `reader`.
pub fn read_password_line(reader: &mut impl BufRead) -> Result<Secret, Failure> {
    // Reserved up front, so reading never moves the bytes and leaves no stray copy.
    let mut line = Zeroizing::new(Vec::with_capacity(LINE_LIMIT));
    let read =
        reader.by_ref().take(LINE_LIMIT as u64).read_until(b'\n', &mut line).map_err(|error| {
            LwError::from_io(ErrorCode::Cancelled, "reading a password from standard input", &error)
        })?;
    if read == 0 {
        return Err(LwError::new(
            ErrorCode::Cancelled,
            "standard input ended before every password was given (--password-stdin reads 1 line per password)",
        )
        .into());
    }
    if read == LINE_LIMIT && line.last() != Some(&b'\n') {
        return Err(Failure::with_action(
            LwError::new(
                ErrorCode::InvalidSelection,
                format!("a password line on standard input is longer than {PASSWORD_MAX_BYTES} bytes"),
            ),
            LINE_ACTION,
        ));
    }
    strip_line_ending(&mut line);
    if line.starts_with(UTF8_BOM) {
        // Some shells put this in front of piped text. It isn't part of what was typed,
        // and removing it would be trimming, so the line is refused.
        return Err(Failure::with_action(
            LwError::new(
                ErrorCode::InvalidSelection,
                "a password line on standard input starts with a UTF-8 byte order mark. Send the passwords \
                 without it. In PowerShell, first set $OutputEncoding and [Console]::InputEncoding to \
                 [System.Text.UTF8Encoding]::new($false)",
            ),
            BOM_ACTION,
        ));
    }
    Secret::from_utf8_bytes(std::mem::take(&mut *line)).map_err(|_| {
        Failure::with_action(
            LwError::new(ErrorCode::InvalidSelection, "a password line on standard input isn't valid UTF-8 text"),
            LINE_ACTION,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8]) -> Vec<Result<String, Failure>> {
        let mut reader = std::io::BufReader::new(input);
        let mut out = Vec::new();
        loop {
            match read_password_line(&mut reader) {
                Ok(secret) => out.push(Ok(secret.expose_str().to_owned())),
                Err(failure) if failure.error.code == ErrorCode::Cancelled => return out,
                Err(failure) => {
                    out.push(Err(failure));
                    return out;
                }
            }
        }
    }

    #[test]
    fn only_one_line_ending_is_removed() {
        let got: Vec<String> = lines(b"simple\n  spaced  \r\n\ttab\t\nlone\rcr\n\n\r\n\r\r\nlast")
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(got, ["simple", "  spaced  ", "\ttab\t", "lone\rcr", "", "", "\r", "last"]);
    }

    #[test]
    fn unicode_passes_through_unchanged() {
        let text = "pässwörd \u{1F512} e\u{301}\n";
        let got = lines(text.as_bytes());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].as_ref().unwrap(), "pässwörd \u{1F512} e\u{301}");
    }

    #[test]
    fn a_byte_order_mark_is_refused_not_taken_into_the_password() {
        // PowerShell can put a UTF-8 BOM in front of what it pipes.
        let got = lines(b"\xef\xbb\xbfpass phrase 1\npass phrase 1\r\n");
        let failure = got[0].as_ref().unwrap_err();
        assert_eq!(failure.error.code, ErrorCode::InvalidSelection, "it still fails closed");
        assert!(failure.error.message.contains("byte order mark"), "{}", failure.error.message);
        // The action talks about the byte order mark, not about picking a folder.
        assert_eq!(failure.action, BOM_ACTION);
        assert_ne!(failure.action, ErrorCode::InvalidSelection.user_action());
        // Elsewhere in a line it's just a character.
        let got = lines("a\u{feff}b\n".as_bytes());
        assert_eq!(got[0].as_ref().unwrap(), "a\u{feff}b");
    }

    #[test]
    fn end_of_input_is_a_cancel() {
        let mut empty = std::io::BufReader::new(&b""[..]);
        let failure = read_password_line(&mut empty).unwrap_err();
        assert_eq!(failure.error.code, ErrorCode::Cancelled);
        assert_eq!(failure.action, ErrorCode::Cancelled.user_action());
    }

    #[test]
    fn input_actions_follow_the_writing_rules() {
        for action in [BOM_ACTION, LINE_ACTION, NO_CONSOLE_ACTION] {
            assert!(!action.contains(';') && !action.contains('\u{2014}'), "{action}");
            assert!(!action.contains("  "), "{action}");
        }
    }

    #[test]
    fn without_a_console_the_action_points_to_the_desktop_app() {
        assert!(NO_CONSOLE_ACTION.contains("lockwell-desktop.exe"), "{NO_CONSOLE_ACTION}");
        assert!(NO_CONSOLE_ACTION.contains("--password-stdin"), "{NO_CONSOLE_ACTION}");
        assert!(!NO_CONSOLE_ACTION.contains("isn't built yet"), "{NO_CONSOLE_ACTION}");
    }

    #[test]
    fn overlong_and_invalid_lines_are_refused_not_cut() {
        let longest = "a".repeat(PASSWORD_MAX_BYTES);
        let got = lines(format!("{longest}\r\n").as_bytes());
        assert_eq!(got[0].as_ref().unwrap().len(), PASSWORD_MAX_BYTES);
        let too_long = "b".repeat(PASSWORD_MAX_BYTES + 3);
        let got = lines(format!("{too_long}\n").as_bytes());
        let failure = got.last().unwrap().as_ref().unwrap_err();
        assert_eq!((failure.error.code, failure.action), (ErrorCode::InvalidSelection, LINE_ACTION));
        let got = lines(b"\xff\xfe\n");
        let failure = got[0].as_ref().unwrap_err();
        assert_eq!((failure.error.code, failure.action), (ErrorCode::InvalidSelection, LINE_ACTION));
        assert!(!failure.error.message.contains('\u{fffd}'));
    }

    #[test]
    fn strip_line_ending_cases() {
        for (input, expected) in [
            (&b"a\r\n"[..], &b"a"[..]),
            (b"a\n", b"a"),
            (b"a\r", b"a\r"),
            (b"a\n\n", b"a\n"),
            (b"a \n", b"a "),
            (b"", b""),
        ] {
            let mut line = input.to_vec();
            strip_line_ending(&mut line);
            assert_eq!(line, expected);
        }
    }
}
