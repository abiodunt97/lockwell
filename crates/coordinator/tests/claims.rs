//! Integration tests for the exclusive claim.

mod common;

use std::fs;
use std::sync::Barrier;

use common::{claim_dir, claim_file, dir_link, names, package, try_symlink_file};
use lockwell_coordinator::{
    CLAIM_TOMBSTONE_PREFIX, ClaimIds, ClaimPurpose, ClaimStatus, HEARTBEAT_FILE, acquire, clear_stale,
    ensure_coordination_dir, inspect, read_heartbeat, release, touch_heartbeat, try_release, verify_held,
};
use lockwell_core::{ClaimToken, ErrorCode, OperationId, SessionId};

fn session() -> ClaimIds {
    ClaimIds { session_id: Some(SessionId::new_random()), operation_id: None }
}

#[test]
fn acquire_writes_only_the_contract_fields() {
    let (t, coord) = package();
    let sid = SessionId::new_random();
    let held = acquire(
        &coord,
        ClaimPurpose::Session,
        ClaimIds { session_id: Some(sid), operation_id: None },
        Some("Office laptop"),
    )
    .unwrap();
    let raw = fs::read(claim_file(&coord)).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["appVersion", "createdAtUnix", "deviceLabel", "purpose", "schemaVersion", "sessionId", "token"]);
    assert_eq!(v["schemaVersion"], 1);
    assert_eq!(v["purpose"], "session");
    assert_eq!(v["token"], held.token().to_hex());
    assert_eq!(v["sessionId"], sid.to_canonical());
    assert_eq!(v["deviceLabel"], "Office laptop");

    // No path. The key list above already rules out a PID, host name or drive letter.
    let text = String::from_utf8(raw).unwrap();
    assert!(!text.contains(&t.path().to_string_lossy().replace('\\', "\\\\")));
    assert!(!text.contains("coordination"));
    if let Ok(host) = std::env::var("COMPUTERNAME") {
        assert!(!text.contains(&host), "claim contains the host name");
    }

    match inspect(&coord).unwrap() {
        ClaimStatus::Held(info) => {
            assert!(info.token.ct_eq(held.token()));
            assert_eq!(&info, held.info());
        }
        other => panic!("expected a held claim, got {other:?}"),
    }
    release(held).unwrap();
}

#[test]
fn maintenance_claim_without_label_omits_optional_fields() {
    let (_t, coord) = package();
    let op = OperationId::new_random();
    let held =
        acquire(&coord, ClaimPurpose::Conversion, ClaimIds { session_id: None, operation_id: Some(op) }, None).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&fs::read(claim_file(&coord)).unwrap()).unwrap();
    assert_eq!(v["purpose"], "conversion");
    assert_eq!(v["operationId"], op.to_canonical());
    assert!(v.get("deviceLabel").is_none());
    assert!(v.get("sessionId").is_none());
    release(held).unwrap();
}

#[test]
fn second_acquire_is_busy_and_names_the_holder() {
    let (_t, coord) = package();
    let held = acquire(&coord, ClaimPurpose::Session, session(), Some("Desk PC")).unwrap();
    let before = fs::read(claim_file(&coord)).unwrap();
    for purpose in [ClaimPurpose::Session, ClaimPurpose::Maintenance, ClaimPurpose::Conversion] {
        let err = acquire(&coord, purpose, ClaimIds::default(), Some("Other")).unwrap_err();
        assert_eq!(err.code, ErrorCode::ItemBusy);
        assert!(err.message.contains("Desk PC"), "{}", err.message);
        assert!(err.message.contains("unlock session"), "{}", err.message);
    }
    assert_eq!(fs::read(claim_file(&coord)).unwrap(), before);
    verify_held(&held).unwrap();
    release(held).unwrap();
    // Free again: the next client wins.
    let next = acquire(&coord, ClaimPurpose::Maintenance, ClaimIds::default(), None).unwrap();
    release(next).unwrap();
}

#[test]
fn two_threads_racing_acquire_exactly_one_wins_each_round() {
    const ROUNDS: usize = 200;
    let (_t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    for round in 0..ROUNDS {
        let barrier = Barrier::new(2);
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..2)
                .map(|i| {
                    let barrier = &barrier;
                    let coord = &coord;
                    s.spawn(move || {
                        let label = format!("Device {i}");
                        barrier.wait();
                        acquire(coord, ClaimPurpose::Session, ClaimIds::default(), Some(&label))
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut winners = Vec::new();
        for r in results {
            match r {
                Ok(held) => winners.push(held),
                Err(e) => assert_eq!(e.code, ErrorCode::ItemBusy, "round {round}: {e}"),
            }
        }
        assert_eq!(winners.len(), 1, "round {round}: {} winners", winners.len());
        let winner = winners.pop().unwrap();
        verify_held(&winner).unwrap();
        match inspect(&coord).unwrap() {
            ClaimStatus::Held(info) => assert!(info.token.ct_eq(winner.token()), "round {round}"),
            other => panic!("round {round}: {other:?}"),
        }
        release(winner).unwrap();
        assert!(names(&coord).is_empty(), "round {round}: {:?}", names(&coord));
    }
}

#[test]
fn release_after_someone_replaced_the_record_is_refused() {
    let (_t, coord) = package();
    let held = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
    // Another party rewrites claim.json with its own token.
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(claim_file(&coord)).unwrap()).unwrap();
    let theirs = ClaimToken::new_random();
    v["token"] = theirs.to_hex().into();
    let replaced = serde_json::to_vec(&v).unwrap();
    fs::write(claim_file(&coord), &replaced).unwrap();

    assert_eq!(verify_held(&held).unwrap_err().code, ErrorCode::RecoveryRequired);
    assert_eq!(touch_heartbeat(&held).unwrap_err().code, ErrorCode::RecoveryRequired);
    let failed = try_release(held).unwrap_err();
    assert_eq!(failed.error.code, ErrorCode::RecoveryRequired);
    assert!(failed.claim.is_none());

    // Their claim is untouched.
    assert_eq!(fs::read(claim_file(&coord)).unwrap(), replaced);
    assert_eq!(names(&coord), ["claim"]);
    assert_eq!(names(&claim_dir(&coord)), ["claim.json"]);
    match inspect(&coord).unwrap() {
        ClaimStatus::Held(info) => assert!(info.token.ct_eq(&theirs)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn release_when_the_claim_was_removed_is_refused() {
    let (_t, coord) = package();
    let held = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
    fs::remove_dir_all(claim_dir(&coord)).unwrap();
    let err = release(held).unwrap_err();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    assert!(names(&coord).is_empty());

    let held = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
    fs::remove_dir_all(&coord).unwrap();
    assert_eq!(verify_held(&held).unwrap_err().code, ErrorCode::RecoveryRequired);
}

#[test]
fn release_removes_claim_heartbeat_and_tombstone() {
    let (_t, coord) = package();
    for _ in 0..25 {
        let held = acquire(&coord, ClaimPurpose::Session, session(), Some("Laptop")).unwrap();
        touch_heartbeat(&held).unwrap();
        touch_heartbeat(&held).unwrap();
        assert_eq!(names(&claim_dir(&coord)), ["claim.json", HEARTBEAT_FILE]);
        let beat = read_heartbeat(&coord).unwrap().unwrap();
        assert!(beat.token.ct_eq(held.token()));
        release(held).unwrap();
        assert!(names(&coord).is_empty(), "{:?}", names(&coord));
        assert_eq!(inspect(&coord).unwrap(), ClaimStatus::Free);
        assert_eq!(read_heartbeat(&coord).unwrap(), None);
    }
}

/// A tombstone that can't be deleted (it holds a link, which the app-owned removal
/// refuses) is left behind. The claim is still released, the link target survives, and
/// every tombstone gets its own unique name.
#[test]
fn tombstones_are_unique_and_a_link_inside_is_never_followed() {
    let (t, coord) = package();
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious.txt"), b"precious").unwrap();

    for _ in 0..2 {
        let held = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
        dir_link(&claim_dir(&coord).join("link"), &outside);
        release(held).unwrap();
        assert_eq!(inspect(&coord).unwrap(), ClaimStatus::Free);
    }
    let left = names(&coord);
    assert_eq!(left.len(), 2, "{left:?}");
    assert_ne!(left[0], left[1]);
    for name in &left {
        let suffix = name.strip_prefix(CLAIM_TOMBSTONE_PREFIX).expect("tombstone prefix");
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
    assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"precious");
    // Tombstones never look like a claim.
    let held = acquire(&coord, ClaimPurpose::Maintenance, ClaimIds::default(), None).unwrap();
    release(held).unwrap();
}

#[test]
fn incomplete_claims_count_as_held() {
    let (_t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    fs::create_dir(claim_dir(&coord)).unwrap();
    assert_eq!(inspect(&coord).unwrap(), ClaimStatus::Incomplete);
    let err = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ItemBusy);
    assert!(err.message.contains("owner is unknown"), "{}", err.message);

    fs::write(claim_file(&coord), b"").unwrap();
    assert_eq!(inspect(&coord).unwrap(), ClaimStatus::Incomplete);
    assert_eq!(acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::ItemBusy);
    assert_eq!(names(&claim_dir(&coord)), ["claim.json"]);
}

fn valid_record() -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": 1,
        "token": ClaimToken::new_random().to_hex(),
        "purpose": "session",
        "appVersion": "0.1.0",
        "createdAtUnix": 1_700_000_000u64,
    })
}

#[test]
fn unreadable_claims_count_as_held() {
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("garbage", b"not json at all {{{".to_vec()),
        ("whitespace", b"   \n".to_vec()),
        ("oversized", vec![b' '; 16 * 1024 + 1]),
        ("array", b"[1,2,3]".to_vec()),
        ("bom", [b"\xEF\xBB\xBF".as_slice(), &serde_json::to_vec(&valid_record()).unwrap()].concat()),
        ("invalid utf8", b"{\"schemaVersion\":1,\"token\":\"\xff\xfe\"}".to_vec()),
    ];
    let mut edit = |name: &'static str, f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = valid_record();
        f(&mut v);
        cases.push((name, serde_json::to_vec(&v).unwrap()));
    };
    edit("unknown field", &|v| v["pid"] = 1234.into());
    edit("hostname field", &|v| v["hostname"] = "box".into());
    edit("schema 2", &|v| v["schemaVersion"] = 2.into());
    edit("uppercase token", &|v| v["token"] = v["token"].as_str().unwrap().to_uppercase().into());
    edit("short token", &|v| v["token"] = "abc".into());
    edit("missing token", &|v| {
        v.as_object_mut().unwrap().remove("token");
    });
    edit("bad purpose", &|v| v["purpose"] = "takeover".into());
    edit("negative time", &|v| v["createdAtUnix"] = (-5).into());
    edit("label with newline", &|v| v["deviceLabel"] = "evil\nlabel".into());
    edit("label with bidi override", &|v| v["deviceLabel"] = "abc\u{202E}gpj.exe".into());
    edit("bad session id", &|v| v["sessionId"] = "8C3E7AB9-5F94-4B76-A0A5-786CBA9888BD".into());
    edit("app version with space", &|v| v["appVersion"] = "1.0 beta".into());
    // Duplicate keys: serde refuses them, so 2 parsers can't disagree on the token.
    let dup = format!(
        "{{\"schemaVersion\":1,\"token\":\"{}\",\"token\":\"{}\",\"purpose\":\"session\",\"appVersion\":\"0.1.0\",\"createdAtUnix\":1}}",
        ClaimToken::new_random().to_hex(),
        ClaimToken::new_random().to_hex()
    );
    cases.push(("duplicate token", dup.into_bytes()));

    let mut reasons = Vec::new();
    for (name, bytes) in cases {
        let (_t, coord) = package();
        ensure_coordination_dir(&coord).unwrap();
        fs::create_dir(claim_dir(&coord)).unwrap();
        fs::write(claim_file(&coord), &bytes).unwrap();
        let status = inspect(&coord).unwrap();
        let ClaimStatus::Unreadable(reason) = &status else {
            panic!("{name}: expected Unreadable, got {status:?}");
        };
        assert!(reason.is_ascii() && !reason.contains('\n'), "{name}: {reason:?}");
        reasons.push(reason.clone());
        let err = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err();
        assert_eq!(err.code, ErrorCode::ItemBusy, "{name}");
        assert_eq!(fs::read(claim_file(&coord)).unwrap(), bytes, "{name}: record changed");
    }
    let mut unique = reasons.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), reasons.len(), "2 different records gave the same reason");
}

#[test]
fn claim_record_that_is_a_folder_is_unreadable() {
    let (_t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    fs::create_dir_all(claim_file(&coord)).unwrap();
    assert!(matches!(inspect(&coord).unwrap(), ClaimStatus::Unreadable(_)));
    assert_eq!(acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::ItemBusy);
}

#[test]
fn clear_stale_removes_a_claim_left_by_a_crashed_client() {
    let (_t, coord) = package();
    let crashed = acquire(&coord, ClaimPurpose::Session, session(), Some("Old laptop")).unwrap();
    touch_heartbeat(&crashed).unwrap();
    let crashed_token = crashed.token().clone();
    // Dropping the claim is what a crash looks like: nothing is released.
    drop(crashed);
    let observed = inspect(&coord).unwrap();
    assert!(matches!(&observed, ClaimStatus::Held(i) if i.token.ct_eq(&crashed_token)));

    clear_stale(&coord, &observed).unwrap();
    assert_eq!(inspect(&coord).unwrap(), ClaimStatus::Free);
    assert!(names(&coord).is_empty(), "{:?}", names(&coord));
    // Clearing twice with the old observation: it's free now, so the claim changed.
    assert_eq!(clear_stale(&coord, &observed).unwrap_err().code, ErrorCode::ItemBusy);
    // Observed free and still free: nothing to do.
    clear_stale(&coord, &ClaimStatus::Free).unwrap();
}

#[test]
fn clear_stale_removes_incomplete_and_unreadable_claims() {
    let (_t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    fs::create_dir(claim_dir(&coord)).unwrap();
    let observed = inspect(&coord).unwrap();
    assert_eq!(observed, ClaimStatus::Incomplete);
    clear_stale(&coord, &observed).unwrap();
    assert!(names(&coord).is_empty());

    fs::create_dir(claim_dir(&coord)).unwrap();
    fs::write(claim_file(&coord), b"{broken").unwrap();
    let observed = inspect(&coord).unwrap();
    assert!(matches!(observed, ClaimStatus::Unreadable(_)));
    clear_stale(&coord, &observed).unwrap();
    assert!(names(&coord).is_empty());
}

#[test]
fn clear_stale_refuses_when_the_claim_changed_since_inspection() {
    let (_t, coord) = package();

    // Held by A when inspected, now held by B.
    let a = acquire(&coord, ClaimPurpose::Session, session(), Some("A")).unwrap();
    let saw_a = inspect(&coord).unwrap();
    release(a).unwrap();
    let b = acquire(&coord, ClaimPurpose::Session, session(), Some("B")).unwrap();
    let b_record = fs::read(claim_file(&coord)).unwrap();
    let err = clear_stale(&coord, &saw_a).unwrap_err();
    assert_eq!(err.code, ErrorCode::ItemBusy);
    assert!(err.message.contains("device 'B'"), "{}", err.message);
    assert_eq!(fs::read(claim_file(&coord)).unwrap(), b_record);
    verify_held(&b).unwrap();

    // Same token, different record content.
    let saw_b = inspect(&coord).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&b_record).unwrap();
    v["deviceLabel"] = "B renamed".into();
    fs::write(claim_file(&coord), serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(clear_stale(&coord, &saw_b).unwrap_err().code, ErrorCode::ItemBusy);
    verify_held(&b).unwrap();
    fs::write(claim_file(&coord), &b_record).unwrap();

    // Held when inspected, free now.
    let saw_b = inspect(&coord).unwrap();
    release(b).unwrap();
    assert_eq!(clear_stale(&coord, &saw_b).unwrap_err().code, ErrorCode::ItemBusy);

    // Free when inspected, held now.
    let c = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
    assert_eq!(clear_stale(&coord, &ClaimStatus::Free).unwrap_err().code, ErrorCode::ItemBusy);
    verify_held(&c).unwrap();
    release(c).unwrap();

    // Incomplete when inspected, the owner finished writing since.
    fs::create_dir(claim_dir(&coord)).unwrap();
    let saw_incomplete = inspect(&coord).unwrap();
    assert_eq!(saw_incomplete, ClaimStatus::Incomplete);
    fs::write(claim_file(&coord), serde_json::to_vec(&valid_record()).unwrap()).unwrap();
    assert_eq!(clear_stale(&coord, &saw_incomplete).unwrap_err().code, ErrorCode::ItemBusy);
    assert!(matches!(inspect(&coord).unwrap(), ClaimStatus::Held(_)));

    // Unreadable when inspected, different unreadable content now.
    fs::write(claim_file(&coord), b"{first broken").unwrap();
    let saw_broken = inspect(&coord).unwrap();
    fs::write(claim_file(&coord), b"{second broken").unwrap();
    assert_eq!(clear_stale(&coord, &saw_broken).unwrap_err().code, ErrorCode::ItemBusy);
    assert_eq!(fs::read(claim_file(&coord)).unwrap(), b"{second broken");
    assert_eq!(names(&coord), ["claim"]);
}

#[test]
fn ensure_coordination_dir_rules() {
    let (t, coord) = package();
    ensure_coordination_dir(&coord).unwrap();
    ensure_coordination_dir(&coord).unwrap();
    assert!(coord.is_dir());

    let file_in_place = t.path().join("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd").join("file-coord");
    fs::write(&file_in_place, b"x").unwrap();
    assert_eq!(ensure_coordination_dir(&file_in_place).unwrap_err().code, ErrorCode::PathUnsafe);

    let orphan = t.path().join("missing-package").join("coordination");
    assert_eq!(ensure_coordination_dir(&orphan).unwrap_err().code, ErrorCode::PayloadMissing);
    assert_eq!(acquire(&orphan, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::PayloadMissing);
    assert_eq!(inspect(&orphan).unwrap(), ClaimStatus::Free);
}

#[test]
fn links_are_never_followed() {
    let (t, coord) = package();
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(outside.join("claim")).unwrap();
    fs::write(outside.join("keep.txt"), b"keep").unwrap();

    // The coordination folder is a link.
    dir_link(&coord, &outside);
    assert_eq!(ensure_coordination_dir(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(inspect(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(clear_stale(&coord, &ClaimStatus::Incomplete).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(names(&outside), ["claim", "keep.txt"]);
    remove_dir_link(&coord);

    // The claim folder is a link.
    ensure_coordination_dir(&coord).unwrap();
    dir_link(&claim_dir(&coord), &outside);
    assert_eq!(inspect(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(clear_stale(&coord, &ClaimStatus::Incomplete).unwrap_err().code, ErrorCode::PathUnsafe);
    assert_eq!(names(&outside), ["claim", "keep.txt"]);
    remove_dir_link(&claim_dir(&coord));

    // claim.json is a file symlink (needs a privilege on Windows).
    let target = outside.join("record.json");
    fs::write(&target, serde_json::to_vec(&valid_record()).unwrap()).unwrap();
    fs::create_dir(claim_dir(&coord)).unwrap();
    if try_symlink_file(&claim_file(&coord), &target) {
        assert_eq!(inspect(&coord).unwrap_err().code, ErrorCode::PathUnsafe);
        assert_eq!(acquire(&coord, ClaimPurpose::Session, session(), None).unwrap_err().code, ErrorCode::PathUnsafe);
        assert!(target.exists());
    }
}

fn remove_dir_link(link: &std::path::Path) {
    #[cfg(windows)]
    fs::remove_dir(link).unwrap();
    #[cfg(unix)]
    fs::remove_file(link).unwrap();
}

/// A release that the storage refuses (something inside the claim folder is held open
/// without delete sharing) hands the claim back, unchanged, so it can be retried.
#[cfg(windows)]
#[test]
fn busy_release_hands_the_claim_back() {
    use std::os::windows::fs::OpenOptionsExt;

    let (_t, coord) = package();
    let held = acquire(&coord, ClaimPurpose::Session, session(), None).unwrap();
    touch_heartbeat(&held).unwrap();
    let blocker = fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ only
        .open(claim_dir(&coord).join(HEARTBEAT_FILE))
        .unwrap();
    let failed = try_release(held).unwrap_err();
    assert!(matches!(failed.error.code, ErrorCode::ItemBusy | ErrorCode::PermissionDenied), "{}", failed.error);
    let held = failed.claim.expect("the claim is handed back");
    verify_held(&held).unwrap();
    assert_eq!(names(&coord), ["claim"]);
    drop(blocker);
    release(held).unwrap();
    assert!(names(&coord).is_empty());
}
