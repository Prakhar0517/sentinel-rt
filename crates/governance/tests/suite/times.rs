use sentinel_governance::Timestamp;

use crate::rig::at;

#[test]
fn every_way_to_write_a_moment_has_one_canonical_form() {
    for text in [
        "2027-01-10T10:00:00Z",
        "2027-01-10T15:30:00+05:30",
        "2027-01-10T10:00:00.999Z",
        "2027-01-10T05:00:00-05:00",
    ] {
        assert_eq!(at(text).to_string(), "2027-01-10T10:00:00Z", "{text}");
    }
}

#[test]
fn a_moment_can_be_handed_to_the_date_library_and_back() {
    let moment = at("2027-01-10T10:00:00Z");
    assert_eq!(Timestamp::from(jiff::Timestamp::from(moment)), moment);
}

#[test]
fn a_time_without_an_offset_is_rejected() {
    for text in ["2027-01-10T10:00:00", "2027-01-10", "10:00", "tomorrow", ""] {
        assert!(text.parse::<Timestamp>().is_err(), "{text:?} was accepted");
    }
}

#[test]
fn seconds_since_an_earlier_moment_never_go_negative() {
    let (early, late) = (at("2027-01-10T10:00:00Z"), at("2027-01-10T10:01:30Z"));
    assert_eq!(late.secs_since(early), 90);
    assert_eq!(early.secs_since(late), 0);
}

/// A deadline too far away to represent counts as reached, never as unlimited.
#[test]
fn a_deadline_past_the_end_of_time_is_now() {
    let end = at("9999-12-30T00:00:00Z");
    assert_eq!(end.plus_secs(u32::MAX), end);
}
