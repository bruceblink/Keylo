use super::FileInput;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

fn parse(value: Value) -> Option<FileInput> {
    FileInput::parse(&serde_json::to_vec(&value).unwrap())
}

fn upload(name: &str, media_type: &str, content: &[u8]) -> Value {
    json!({ "name": name, "media_type": media_type, "content_base64": STANDARD.encode(content) })
}

#[test]
fn accepts_only_matching_text_files_and_preserves_original_bytes() {
    for (name, media_type) in [("说明.TXT", "text/plain"), ("data.CSV", "text/csv")] {
        let content = "名称\t值\r\n1,2\n".as_bytes();
        let file = parse(upload(name, media_type, content)).unwrap();
        assert_eq!(file.name, name);
        assert_eq!(file.media_type, media_type);
        assert_eq!(file.content, content);
    }
}

#[test]
fn rejects_invalid_names_media_types_and_extra_fields() {
    for name in [
        ".txt", "a/b.txt", "a\\b.txt", " a.txt", "a .txt\n", "a\0.txt", "a.pdf",
    ] {
        assert!(
            parse(upload(name, "text/plain", b"hello")).is_none(),
            "{name:?}"
        );
    }
    assert!(parse(upload(
        &format!("{}.txt", "中".repeat(84)),
        "text/plain",
        b"x"
    ))
    .is_none());
    assert!(parse(upload("a.csv", "text/plain", b"x")).is_none());
    assert!(parse(upload("a.txt", "text/html", b"x")).is_none());
    let mut extra = upload("a.txt", "text/plain", b"x");
    extra["extra"] = json!(true);
    assert!(parse(extra).is_none());
}

#[test]
fn rejects_invalid_base64_binary_controls_and_size_boundaries() {
    for content in [&b""[..], &b"\xff"[..], &b"a\0b"[..], &b"a\x7fb"[..]] {
        assert!(parse(upload("a.txt", "text/plain", content)).is_none());
    }
    assert!(
        parse(json!({"name":"a.txt", "media_type":"text/plain", "content_base64":"@@@"})).is_none()
    );
    assert!(parse(upload("a.txt", "text/plain", &vec![b'x'; 1_048_576])).is_some());
    assert!(parse(upload("a.txt", "text/plain", &vec![b'x'; 1_048_577])).is_none());
}
