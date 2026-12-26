use super::*;
use serde_json::json;

#[test]
fn text_and_time_validation() {
    let base = json!({"title":"标题","body":"第一行\n第二行","audience":"all","starts_at":null,"ends_at":null});
    assert!(serde_json::from_value::<AnnouncementWrite>(base.clone())
        .unwrap()
        .valid());
    for (field, value) in [
        ("title", json!(" title")),
        ("body", json!("a\tb")),
        ("body", json!("a\r\nb")),
        ("title", json!("")),
        ("body", json!("x".repeat(3001))),
    ] {
        let mut input = base.clone();
        input[field] = value;
        assert!(!serde_json::from_value::<AnnouncementWrite>(input)
            .unwrap()
            .valid());
    }
    let mut invalid = base.clone();
    invalid["starts_at"] = json!("2026-01-01T00:00:00+01:00");
    assert!(serde_json::from_value::<AnnouncementWrite>(invalid).is_err());
    for (time, valid) in [
        ("2026-01-01T00:00:00Z", true),
        ("2026-01-01T00:00:00.123456+00:00", true),
        ("2026-01-01T00:00:00.0000001Z", false),
        ("2026-01-01T00:00:00-00:00", false),
        ("2026-01-01t00:00:00Z", false),
        ("2026-01-01 00:00:00Z", false),
    ] {
        let mut input = base.clone();
        input["starts_at"] = json!(time);
        assert_eq!(
            serde_json::from_value::<AnnouncementWrite>(input).is_ok(),
            valid
        );
    }
    let mut invalid = base.clone();
    invalid["extra"] = json!(1);
    assert!(serde_json::from_value::<AnnouncementWrite>(invalid).is_err());
}

#[test]
fn transition_matrix_is_explicit() {
    use AnnouncementStatus::*;
    assert!(Draft.permits(Published) && Draft.permits(Archived));
    assert!(Published.permits(Withdrawn));
    assert!(Withdrawn.permits(Draft) && Withdrawn.permits(Archived));
    for state in [Draft, Published, Withdrawn, Archived] {
        assert!(!state.permits(state));
    }
    assert!(!Archived.permits(Draft) && !Draft.permits(Withdrawn));
}
