//! Dictionary task health exposes organization aggregates without identities.

use super::{matches_schema, specification};
use serde_json::json;

#[test]
fn dictionary_job_health_is_scoped_and_uses_current_task_state() {
    let spec = specification();
    let path = "/organizations/{organization_id}/dashboard/dictionary-job-health";
    let operation = &spec["paths"][path]["get"];
    assert_eq!(
        operation["operationId"],
        "getOrganizationDashboardDictionaryJobHealth"
    );
    assert_eq!(operation["x-access-scope"], "organization");
    assert_eq!(
        operation["x-required-permission"],
        "organization.dictionary_job_statistics.read"
    );
    assert_eq!(
        operation["parameters"][0]["schema"]["enum"],
        json!(["7d", "30d", "13w"])
    );
    assert_eq!(operation["parameters"][0]["schema"]["default"], "30d");
    assert!(operation["description"]
        .as_str()
        .is_some_and(|description| {
            description.contains("created_at")
                && description.contains("observed_at")
                && description.contains("不保存状态历史")
        }));

    let schema = &spec["components"]["schemas"]["OrganizationDictionaryJobHealth"];
    let mut value = json!({
        "scope": "organization",
        "organization_id": "org",
        "range": "7d",
        "basis": "recorded_dictionary_jobs",
        "coverage": "unknown",
        "observed_at": "2026-12-27T12:00:00Z",
        "window_start": "2026-12-20T12:00:00Z",
        "previous_start": "2026-12-13T12:00:00Z",
        "current": null,
        "previous": null
    });
    assert!(matches_schema(&spec, schema, &value));

    let reasons = json!({
        "source_changed": 1,
        "permission_denied": 0,
        "attempts_exhausted": 0,
        "invalid_import_file": 0
    });
    let counts = json!({
        "total": 4,
        "queued": 1,
        "running": 1,
        "succeeded": 1,
        "failed": 1,
        "cancelled": 0,
        "success_rate": 0.5,
        "failure_reasons": reasons
    });
    value["current"] = json!({ "import": counts.clone(), "export": counts.clone() });
    assert!(matches_schema(&spec, schema, &value));

    value["current"]["import"]["user_id"] = json!("private");
    assert!(!matches_schema(&spec, schema, &value));
    value["current"]["import"] = counts;
    value["current"]["import"]["queued"] = json!(-1);
    assert!(!matches_schema(&spec, schema, &value));
}
