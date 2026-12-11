use lockwell_storage::names::{NameProblem, check_portable_name, collision_key, nfc};
use proptest::prelude::*;

#[test]
fn reserved_device_names_are_rejected() {
    for name in [
        "CON",
        "con",
        "Con",
        "con.txt",
        "PRN",
        "AUX",
        "NUL",
        "nul.tar.gz",
        "COM0",
        "COM1",
        "com9",
        "LPT0",
        "LPT9.log",
        "COM\u{B9}",
        "com\u{B2}.txt",
        "LPT\u{B3}",
        "aux .txt",
        "CONIN$",
        "conin$",
        "CONOUT$",
        "Conout$.txt",
        "conin$ .log",
    ] {
        assert_eq!(check_portable_name(name), Err(NameProblem::WindowsReservedName), "{name:?}");
    }
}

#[test]
fn near_misses_of_device_names_are_fine() {
    for name in [
        "COM10",
        "LPT",
        "CONSOLE",
        "console.txt",
        "aux_file",
        "xnul",
        "COM\u{B4}",
        "LPT1x.txt",
        "prn-list",
        "CONIN",
        "CONOUT",
        "CONIN$x",
        "xCONOUT$",
        "$CONIN",
    ] {
        assert_eq!(check_portable_name(name), Ok(()), "{name:?}");
    }
}

#[test]
fn trailing_dot_or_space_is_rejected() {
    for name in ["a.", "a ", "a.txt.", "file. ", "x  "] {
        assert_eq!(check_portable_name(name), Err(NameProblem::TrailingDotOrSpace), "{name:?}");
    }
}

#[test]
fn every_forbidden_character_is_rejected() {
    for c in ['<', '>', ':', '"', '|', '?', '*'] {
        let name = format!("a{c}b");
        assert_eq!(check_portable_name(&name), Err(NameProblem::InvalidChar(c)), "{name:?}");
    }
    assert_eq!(check_portable_name("a/b"), Err(NameProblem::ContainsSeparator));
    assert_eq!(check_portable_name("a\\b"), Err(NameProblem::ContainsSeparator));
}

#[test]
fn control_characters_are_rejected() {
    for code in 0u32..0x20 {
        let c = char::from_u32(code).unwrap();
        let name = format!("x{c}y");
        assert_eq!(check_portable_name(&name), Err(NameProblem::ControlChar), "U+{code:04X}");
    }
    // DEL and other C1 controls aren't in the contract's range.
    assert_eq!(check_portable_name("x\u{7F}y"), Ok(()));
}

#[test]
fn length_limits() {
    assert_eq!(check_portable_name(&"a".repeat(255)), Ok(()));
    assert_eq!(check_portable_name(&"a".repeat(256)), Err(NameProblem::TooLong));
    // 127 two-byte characters fit, 128 are 256 UTF-8 bytes.
    assert_eq!(check_portable_name(&"\u{e9}".repeat(127)), Ok(()));
    assert_eq!(check_portable_name(&"\u{e9}".repeat(128)), Err(NameProblem::TooLong));
    // 128 emoji are 256 UTF-16 units.
    assert_eq!(check_portable_name(&"\u{1F600}".repeat(128)), Err(NameProblem::TooLong));
    // U+0344 is 2 bytes but its NFC form is 2 characters, 4 bytes. The NFC form must fit too.
    assert_eq!(check_portable_name(&"\u{344}".repeat(100)), Err(NameProblem::TooLong));
}

#[test]
fn dot_names_and_empty() {
    assert_eq!(check_portable_name(""), Err(NameProblem::Empty));
    assert_eq!(check_portable_name("."), Err(NameProblem::DotOrDotDot));
    assert_eq!(check_portable_name(".."), Err(NameProblem::DotOrDotDot));
}

#[test]
fn ordinary_names_are_accepted() {
    for name in
        ["Passport.pdf", "My File (1).txt", "caf\u{e9}", ".hidden", "a.b.c", "...x", "\u{65e5}\u{672c}", "-", "~$lock"]
    {
        assert_eq!(check_portable_name(name), Ok(()), "{name:?}");
    }
}

#[test]
fn nfc_and_collision_keys() {
    assert_eq!(nfc("e\u{301}"), "\u{e9}");
    assert_eq!(collision_key("A"), collision_key("a"));
    assert_eq!(collision_key("\u{e9}"), collision_key("e\u{301}"));
    assert_eq!(collision_key("\u{c9}.TXT"), collision_key("e\u{301}.txt"));
    assert_ne!(collision_key("a"), collision_key("b"));
    assert_ne!(collision_key("\u{e9}"), collision_key("e"));
}

proptest! {
    // Integration tests have no lib.rs next to them for a regressions file.
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn check_portable_name_never_panics(s in any::<String>()) {
        let _ = check_portable_name(&s);
    }

    #[test]
    fn collision_key_is_idempotent(s in any::<String>()) {
        let k = collision_key(&s);
        prop_assert_eq!(collision_key(&k), k.clone());
        prop_assert_eq!(collision_key(&nfc(&s)), k);
    }

    #[test]
    fn nfc_is_idempotent(s in any::<String>()) {
        let once = nfc(&s);
        prop_assert_eq!(nfc(&once), once);
    }

    #[test]
    fn simple_names_are_accepted(s in "[A-Za-z0-9_][A-Za-z0-9_ .-]{0,60}[A-Za-z0-9_]") {
        let stem = s.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
        let device = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
            || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit());
        prop_assume!(!device);
        prop_assert_eq!(check_portable_name(&s), Ok(()));
    }

    #[test]
    fn accepted_names_respect_limits(s in any::<String>()) {
        if check_portable_name(&s).is_ok() {
            prop_assert!(!s.is_empty());
            prop_assert!(s.len() <= 255);
            prop_assert!(s.encode_utf16().count() <= 255);
            prop_assert!(!s.contains('/') && !s.contains('\\'));
            prop_assert!(!s.ends_with('.') && !s.ends_with(' '));
        }
    }
}
