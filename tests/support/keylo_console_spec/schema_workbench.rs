use serde_json::Value;

pub(super) fn matches_workbench_limits(schema: &Value, value: &Value) -> bool {
    if schema["x-workbench-limits"] != true {
        return true;
    }
    let Some(limit) = value["announcement_limit"].as_u64() else {
        return false;
    };
    let Some(announcements) = value["announcements"].as_array() else {
        return false;
    };
    let Some(activity) = value["recent_activity"].as_array() else {
        return false;
    };
    announcements.len() as u64 <= limit && (value["show_activity"] == true || activity.is_empty())
}
