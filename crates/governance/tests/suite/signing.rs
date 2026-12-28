use sentinel_governance::*;

use crate::rig::*;

/// Computed separately with Python's `hmac` over the documented canonical form.
/// If this fails, every authorization already signed has just become invalid.
#[test]
fn signature_matches_an_independent_implementation() {
    let key =
        SecretKey::from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap();
    let signed = sign_authorization(&key, grant()).unwrap();
    assert_eq!(
        serde_json::to_value(&signed).unwrap()["signature"],
        "cc4f22fa01972b6337241fd6a5e74761de53335fb4d81cb1f2546b64c2c7def1"
    );
}

#[test]
fn a_signed_authorization_survives_a_json_round_trip() {
    let rig = Rig::new();
    let json = serde_json::to_string_pretty(&signed(grant())).unwrap();
    let auth: SignedAuthorization = serde_json::from_str(&json).unwrap();
    assert_eq!(rig.reasons_signed(&auth, &recon(), None), []);
}

/// Edits each field of the signed JSON in turn, as an attacker with the file would.
#[test]
fn changing_any_signed_field_breaks_the_signature() {
    let rig = Rig::new();
    let original = serde_json::to_value(signed(grant())).unwrap();
    for (path, value) in [
        ("/grant/authorization_id", serde_json::json!(OTHER)),
        ("/grant/assessment_id", serde_json::json!(OTHER)),
        ("/grant/issued_by", serde_json::json!("mallory")),
        ("/grant/targets", serde_json::json!(["10.20.0.0/24", "198.51.100.1"])),
        ("/grant/test_types", serde_json::json!(["recon", "load_test", "adversary_emulation"])),
        ("/grant/max_risk", serde_json::json!("safe")),
        ("/grant/window/start", serde_json::json!("2027-01-10T09:00:00Z")),
        ("/grant/window/end", serde_json::json!("2027-01-10T14:30:00Z")),
        ("/grant/limits/duration_secs", serde_json::json!(1801)),
        ("/grant/limits/rps", serde_json::json!(501)),
        ("/grant/limits/concurrency", serde_json::json!(51)),
        ("/grant/expires_at", serde_json::json!("2028-01-10T15:00:00Z")),
    ] {
        let mut edited = original.clone();
        *edited.pointer_mut(path).unwrap() = value;
        let auth: SignedAuthorization = serde_json::from_value(edited).unwrap();
        let reasons = rig.reasons_signed(&auth, &recon(), None);
        assert!(reasons.contains(&DenyReason::InvalidSignature), "{path}: {reasons:?}");
    }
}

#[test]
fn malformed_signatures_are_denied() {
    let rig = Rig::new();
    let original = serde_json::to_value(signed(grant())).unwrap();
    let good = original["signature"].as_str().unwrap().to_owned();
    for bad in ["", "zz", &good[..62], &format!("{good}00")] {
        let mut edited = original.clone();
        edited["signature"] = bad.into();
        let auth: SignedAuthorization = serde_json::from_value(edited).unwrap();
        assert_eq!(
            rig.reasons_signed(&auth, &recon(), None),
            [DenyReason::InvalidSignature],
            "{bad:?}"
        );
    }
}

#[test]
fn an_authorization_signed_with_another_key_is_denied() {
    let rig = Rig::new();
    let auth = sign_authorization(&key(9), grant()).unwrap();
    assert!(!rig.engine.is_genuine(&auth));
    assert!(rig.engine.is_genuine(&signed(grant())));
    assert_eq!(rig.reasons_signed(&auth, &recon(), None), [DenyReason::InvalidSignature]);
}

/// A field this version doesn't know would be dropped before the signature
/// check, so the signer and the engine could disagree about what was granted.
#[test]
fn unknown_fields_are_rejected() {
    let mut json = serde_json::to_value(signed(grant())).unwrap();
    json["grant"]["exclude"] = serde_json::json!(["10.20.0.9"]);
    assert!(serde_json::from_value::<SignedAuthorization>(json).is_err());
}

#[test]
fn unusable_grants_are_invalid_and_not_signed() {
    assert_eq!(grant().validate(), Ok(()));
    type Edit = fn(&mut AuthorizationGrant);
    let cases: [(Edit, GrantError); 7] = [
        (|g| g.targets.clear(), GrantError::NoTargets),
        (|g| g.test_types.clear(), GrantError::NoTestTypes),
        (|g| g.window.end = g.window.start, GrantError::EmptyWindow),
        (|g| g.expires_at = g.window.start, GrantError::ExpiresBeforeWindow),
        (|g| g.limits.duration_secs = 0, GrantError::ZeroLimit),
        (|g| g.limits.rps = 0, GrantError::ZeroLimit),
        (|g| g.limits.concurrency = 0, GrantError::ZeroLimit),
    ];
    for (edit, want) in cases {
        let mut g = grant();
        edit(&mut g);
        assert_eq!(g.validate(), Err(want.clone()));
        assert_eq!(sign_authorization(&key(1), g).unwrap_err(), want);
    }
}

/// The person signing reads this name on a screen, so it must not be able to
/// hide, redraw or reorder the rest of the scope.
#[test]
fn an_owner_that_could_deceive_the_signer_is_refused() {
    let owned_by = |name: &str| {
        let mut g = grant();
        g.issued_by = name.into();
        sign_authorization(&key(1), g).map(|_| ())
    };
    let too_long = "a".repeat(101);
    for name in [
        "",
        "  ",
        "Asha\nAddresses:  127.0.0.1",
        "Asha\r",
        "Asha\u{1b}[8m",
        "Asha\u{9b}8m",
        "Asha\u{202e}oaR",
        "Asha\u{2066}",
        "Asha\u{2028}Tests: none",
        "Asha\u{200f}",
        "Asha\u{feff}",
        &too_long,
    ] {
        assert_eq!(owned_by(name), Err(GrantError::UnreadableOwner), "{name:?}");
    }
    let longest = "a".repeat(100);
    let real =
        ["Asha Rao", "O'Neil & Sons (IT), Zürich", "आशा राव", "क्\u{200d}ष", "山田 花子", &longest];
    for name in real {
        assert_eq!(owned_by(name), Ok(()), "{name:?}");
    }
}

/// Nobody checks an endless list before agreeing to it.
#[test]
fn a_scope_too_long_to_read_is_refused() {
    let mut g = grant();
    g.targets = (0..50).map(|n| target(&format!("10.20.0.{n}"))).collect();
    assert_eq!(g.validate(), Ok(()));
    g.targets.insert(target("10.20.1.1"));
    assert_eq!(g.validate(), Err(GrantError::TooManyTargets));
}

#[test]
fn weak_keys_are_rejected() {
    assert!(SecretKey::from_hex(&"ab".repeat(31)).is_err());
    assert!(SecretKey::from_hex("not hex").is_err());
    assert!(SecretKey::from_hex(&"ab".repeat(32)).is_ok());
}

#[test]
fn generated_keys_differ_and_reload() {
    let (a, b) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    assert_ne!(*a.to_hex(), *b.to_hex());
    assert!(SecretKey::from_hex(&a.to_hex()).is_ok());
}

#[test]
fn debug_output_hides_the_key() {
    assert_eq!(format!("{:?}", key(0xab)), "SecretKey(redacted)");
}
