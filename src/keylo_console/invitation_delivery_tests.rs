use super::message;

#[test]
fn message_delivers_credential_only_in_plain_text_body() {
    let mail = message("member@example.com", "Acme", "one-time-secret");
    assert_eq!(mail.recipient, "member@example.com");
    assert!(mail.text_body.contains("Acme"));
    assert!(mail.text_body.contains("Accept invitation"));
    assert!(mail
        .text_body
        .lines()
        .any(|line| line == "邀请凭据 / Invitation credential: one-time-secret"));
    assert!(!mail.text_body.contains("https://"));
    assert!(!mail.subject.contains("one-time-secret"));
    assert!(!format!("{mail:?}").contains("one-time-secret"));
}
