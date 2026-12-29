//! 校验 Keylo Console 首批产品 API 设计。测试检查规格和示例，不启动业务路由。

use serde_json::Value;
use std::collections::BTreeSet;

fn resolve<'a>(spec: &'a Value, node: &'a Value) -> &'a Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(reference) => spec
            .pointer(reference.strip_prefix('#').expect("local reference"))
            .expect("reference exists"),
        None => node,
    }
}

fn check_references(spec: &Value, node: &Value) {
    if node.get("$ref").is_some() {
        resolve(spec, node);
    }
    match node {
        Value::Object(fields) => fields
            .values()
            .for_each(|value| check_references(spec, value)),
        Value::Array(items) => items.iter().for_each(|value| check_references(spec, value)),
        _ => (),
    }
}

// 规格示例只使用这些 JSON Schema 约束。扩展规格时同步扩展检查。
fn matches_schema(spec: &Value, schema: &Value, value: &Value) -> bool {
    let schema = resolve(spec, schema);
    if schema["not"]
        .as_object()
        .is_some_and(|_| matches_schema(spec, &schema["not"], value))
        || schema["allOf"].as_array().is_some_and(|variants| {
            !variants
                .iter()
                .all(|variant| matches_schema(spec, variant, value))
        })
    {
        return false;
    }
    if let Some(variants) = schema["oneOf"].as_array() {
        return variants
            .iter()
            .filter(|variant| matches_schema(spec, variant, value))
            .count()
            == 1;
    }
    let matches_type = match schema["type"].as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("integer") => value.is_i64() || value.is_u64(),
        Some("number") => value.is_number(),
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        None => true,
        other => panic!("unsupported type {other:?}"),
    };
    if !matches_type
        || schema
            .get("const")
            .is_some_and(|expected| expected != value)
    {
        return false;
    }
    if schema["enum"]
        .as_array()
        .is_some_and(|values| !values.contains(value))
    {
        return false;
    }
    if let Some(minimum) = schema["minimum"].as_f64() {
        if value.as_f64().is_none_or(|number| number < minimum) {
            return false;
        }
    }
    if let Some(maximum) = schema["maximum"].as_f64() {
        if value.as_f64().is_none_or(|number| number > maximum) {
            return false;
        }
    }
    if let Some(minimum) = schema["minLength"].as_u64() {
        if value
            .as_str()
            .is_none_or(|text| text.chars().count() < minimum as usize)
        {
            return false;
        }
    }
    if let Some(maximum) = schema["maxLength"].as_u64() {
        if value
            .as_str()
            .is_none_or(|text| text.chars().count() > maximum as usize)
        {
            return false;
        }
    }
    if let Some(limits) = schema.get("x-utf8-byte-length") {
        let Some(text) = value.as_str() else {
            return false;
        };
        if limits["min"]
            .as_u64()
            .is_some_and(|min| text.len() < min as usize)
            || limits["max"]
                .as_u64()
                .is_some_and(|max| text.len() > max as usize)
        {
            return false;
        }
    }
    if let Some(text) = value.as_str() {
        if (schema["x-non-blank"] == true && text.trim().is_empty())
            || schema["x-trimmed-max-length"]
                .as_u64()
                .is_some_and(|max| text.trim().chars().count() > max as usize)
            || schema["x-forbidden-normalized-values"]
                .as_array()
                .is_some_and(|values| {
                    values.iter().any(|value| {
                        value.as_str().is_some_and(|reserved| {
                            reserved.to_lowercase() == text.trim().to_lowercase()
                        })
                    })
                })
            || (schema["x-no-surrounding-whitespace"] == true && text.trim() != text)
            || (schema["x-no-control-characters"] == true
                && text
                    .chars()
                    .any(|c| c.is_control() && !(c == '\n' && schema["x-allow-line-feed"] == true)))
        {
            return false;
        }
    }
    if !schema_time::matches_time_constraints(schema, value) {
        return false;
    }
    if !schema_workbench::matches_workbench_limits(schema, value) {
        return false;
    }
    if let Some(pattern) = schema["pattern"].as_str() {
        if !schema_pattern::matches_pattern(pattern, value) {
            return false;
        }
    }
    if let Some(required) = schema["required"].as_array() {
        if required
            .iter()
            .any(|key| value.get(key.as_str().unwrap()).is_none())
        {
            return false;
        }
    }
    matches_object_fields(spec, schema, value) && matches_array_items(spec, schema, value)
}

fn matches_object_fields(spec: &Value, schema: &Value, value: &Value) -> bool {
    let Some(properties) = schema["properties"].as_object() else {
        return true;
    };
    let Some(fields) = value.as_object() else {
        return false;
    };
    fields.iter().all(|(key, item)| match properties.get(key) {
        Some(property) => matches_schema(spec, property, item),
        None => schema["additionalProperties"] != false,
    })
}

fn matches_array_items(spec: &Value, schema: &Value, value: &Value) -> bool {
    let Some(items) = schema.get("items") else {
        return true;
    };
    value.as_array().is_some_and(|values| {
        if schema["minItems"]
            .as_u64()
            .is_some_and(|limit| values.len() < limit as usize)
        {
            return false;
        }
        if schema["maxItems"]
            .as_u64()
            .is_some_and(|limit| values.len() > limit as usize)
        {
            return false;
        }
        if let Some(key) = schema["x-unique-by"].as_str() {
            if !values.iter().enumerate().all(|(index, item)| {
                item.get(key).is_some_and(|field| {
                    values[..index]
                        .iter()
                        .all(|prior| prior.get(key) != Some(field))
                })
            }) {
                return false;
            }
        }
        let unique = schema["uniqueItems"] != true
            || values
                .iter()
                .enumerate()
                .all(|(index, item)| !values[..index].contains(item));
        unique && values.iter().all(|item| matches_schema(spec, items, item))
    })
}

fn specification() -> Value {
    serde_json::from_str(include_str!("../docs/design/keylo.openapi.json"))
        .expect("valid OpenAPI JSON")
}

#[path = "support/keylo_console_spec/announcement_contract.rs"]
mod announcement_contract;
#[path = "support/keylo_console_spec/approval_contract.rs"]
mod approval_contract;
#[path = "support/keylo_console_spec/dictionary_contract.rs"]
mod dictionary_contract;
#[path = "support/keylo_console_spec/dictionary_delete_contract.rs"]
mod dictionary_delete_contract;
#[path = "support/keylo_console_spec/file_contract.rs"]
mod file_contract;
#[path = "support/keylo_console_spec/invitation_contract.rs"]
mod invitation_contract;
#[path = "support/keylo_console_spec/job_contract.rs"]
mod job_contract;
#[path = "support/keylo_console_spec/operation_examples.rs"]
mod operation_examples;
#[path = "support/keylo_console_spec/operations.rs"]
mod operations;
#[path = "support/keylo_console_spec/organization_contract.rs"]
mod organization_contract;
#[path = "support/keylo_console_spec/parameter_contract.rs"]
mod parameter_contract;
#[path = "support/keylo_console_spec/schema_pattern.rs"]
mod schema_pattern;
#[path = "support/keylo_console_spec/schema_time.rs"]
mod schema_time;
#[path = "support/keylo_console_spec/schema_workbench.rs"]
mod schema_workbench;
#[path = "support/keylo_console_spec/session_contract.rs"]
mod session_contract;
#[path = "support/keylo_console_spec/workbench_contract.rs"]
mod workbench_contract;

#[path = "support/keylo_console_spec/accounts_contract.rs"]
mod accounts_contract;
#[path = "support/keylo_console_spec/accounts_status_contract.rs"]
mod accounts_status_contract;
#[path = "support/keylo_console_spec/dashboard_contract.rs"]
mod dashboard_contract;
#[path = "support/keylo_console_spec/dashboard_health_contract.rs"]
mod dashboard_health_contract;
#[path = "support/keylo_console_spec/department_contract.rs"]
mod department_contract;
#[path = "support/keylo_console_spec/dictionary_job_health_contract.rs"]
mod dictionary_job_health_contract;
#[path = "support/keylo_console_spec/identity_sources_contract.rs"]
mod identity_sources_contract;
#[path = "support/keylo_console_spec/inbox_contract.rs"]
mod inbox_contract;
#[path = "support/keylo_console_spec/login_statistics_contract.rs"]
mod login_statistics_contract;
#[path = "support/keylo_console_spec/profile_contract.rs"]
mod profile_contract;
#[path = "support/keylo_console_spec/role_create_contract.rs"]
mod role_create_contract;
#[path = "support/keylo_console_spec/role_detail_contract.rs"]
mod role_detail_contract;
#[path = "support/keylo_console_spec/role_edit_contract.rs"]
mod role_edit_contract;
#[path = "support/keylo_console_spec/workspace_tabs_contract.rs"]
mod workspace_tabs_contract;

#[test]
fn product_operations_have_one_route_and_explicit_access() {
    let spec = specification();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["info"]["version"], "1.10.0");
    assert_eq!(spec["x-status"], "implemented");
    assert_eq!(
        spec["x-implemented-operations"],
        serde_json::json!(operations::DECLARED_IDS)
    );
    assert_eq!(spec["servers"], serde_json::json!([{"url":"/api/v1"}]));
    check_references(&spec, &spec);
    let mut ids = BTreeSet::new();
    for &(path, method, id, scope, permission) in operations::OPERATIONS
        .iter()
        .chain(accounts_status_contract::OPERATIONS)
        .chain(role_detail_contract::OPERATIONS)
        .chain(role_create_contract::OPERATIONS)
        .chain(role_edit_contract::OPERATIONS)
        .chain(department_contract::OPERATIONS)
        .chain(inbox_contract::OPERATIONS)
    {
        let operation = &spec["paths"][path][method];
        assert_eq!(operation["operationId"], id);
        assert!(ids.insert(id));
        assert_eq!(operation["x-access-scope"], scope);
        assert!(operation["summary"]
            .as_str()
            .is_some_and(|text| !text.is_empty()));
        assert!(operation["tags"]
            .as_array()
            .is_some_and(|tags| !tags.is_empty()));
        if !permission.is_empty() {
            assert_eq!(operation["x-required-permission"], permission);
        }
        let security = match scope {
            "public" => serde_json::json!([]),
            "preauth" | "installation" => serde_json::json!([{"preauthCookie":[],"csrfToken":[]}]),
            _ if method != "get" => serde_json::json!([{"sessionCookie":[],"csrfToken":[]}]),
            _ => serde_json::json!([{"sessionCookie":[]}]),
        };
        assert_eq!(operation["security"], security);
        operation_examples::check_examples(&spec, operation);
    }
    let count: usize = spec["paths"]
        .as_object()
        .unwrap()
        .values()
        .map(|path| {
            path.as_object()
                .unwrap()
                .keys()
                .filter(|key| key.as_str() != "parameters")
                .count()
        })
        .sum();
    assert_eq!(count, ids.len());
}

#[test]
fn implemented_operations_match_the_mounted_route_registry() {
    let spec = specification();
    let declared = spec["x-implemented-operations"].as_array().unwrap();
    let declared_ids: BTreeSet<_> = declared.iter().map(|id| id.as_str().unwrap()).collect();
    let routes = keylo::keylo_console::registry::PRODUCT_ROUTES;
    let route_ids: BTreeSet<_> = routes.iter().map(|route| route.id).collect();
    assert_eq!(declared_ids.len(), declared.len());
    assert_eq!(declared_ids, route_ids);
    for route in routes {
        let path = route.path.strip_prefix("/api/v1").expect("product prefix");
        assert_eq!(
            spec["paths"][path][route.method.as_str()]["operationId"],
            route.id
        );
    }
}

#[test]
fn installation_schema_is_separate_from_login_and_documents_input_limits() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let install = &schemas["InstallationRequest"];
    let administrator = resolve(&spec, &install["properties"]["administrator"]);
    assert_ne!(administrator, &schemas["LoginRequest"]);
    let fields = &administrator["properties"];
    assert_eq!(
        fields["username"]["x-utf8-byte-length"],
        serde_json::json!({"max":255})
    );
    assert_eq!(
        fields["password"]["x-utf8-byte-length"],
        serde_json::json!({"min":8,"max":72})
    );
    assert_eq!(
        fields["password"]["x-required-character-classes"],
        serde_json::json!([
            "ascii-uppercase",
            "ascii-lowercase",
            "ascii-digit",
            "password-special"
        ])
    );
    assert_eq!(fields["username"]["x-no-surrounding-whitespace"], true);
    assert_eq!(fields["username"]["x-no-control-characters"], true);
    let name = &install["properties"]["organization_name"];
    assert_eq!(name["x-non-blank"], true);
    assert_eq!(name["x-no-control-characters"], true);
    assert_eq!(name["maxLength"], 200);
    let example = &spec["paths"]["/installation"]["post"]["requestBody"]["content"]
        ["application/json"]["example"];
    assert!(matches_schema(&spec, install, example));
    for (field, value) in [
        ("organization_name", serde_json::json!("  ")),
        ("organization_name", serde_json::json!("org\nname")),
    ] {
        let mut invalid = example.clone();
        invalid[field] = value;
        assert!(!matches_schema(&spec, install, &invalid));
    }
    for username in [" admin".to_owned(), "a".repeat(256), "用".repeat(86)] {
        let mut invalid = example.clone();
        invalid["administrator"]["username"] = serde_json::json!(username);
        assert!(!matches_schema(&spec, install, &invalid));
    }
    let mut invalid = example.clone();
    invalid["administrator"]["password"] = serde_json::json!("用".repeat(25));
    assert!(!matches_schema(&spec, install, &invalid));
}

#[test]
fn bootstrap_example_uses_enabled_mode_manifest_keys() {
    let spec = specification();
    let example = &spec["paths"]["/bootstrap"]["get"]["responses"]["200"]["content"]
        ["application/json"]["example"];
    let manifest = keylo::config::KeyloMode::StandaloneAdmin.mode_manifest();
    let modules: Vec<_> = manifest
        .modules
        .iter()
        .filter(|module| module.state == keylo::mode_manifest::ModeModuleState::Enabled)
        .map(|module| module.key)
        .collect();
    assert_eq!(example["mode"], manifest.mode);
    assert_eq!(example["modules"], serde_json::json!(modules));
}

#[test]
fn installation_contract_requires_origin_and_excludes_credentials_from_results() {
    let spec = specification();
    let operation = &spec["paths"]["/installation"]["post"];
    let origin = resolve(&spec, &operation["parameters"][0]);
    assert_eq!(origin["name"], "Origin");
    assert_eq!(origin["in"], "header");
    assert_eq!(origin["required"], true);
    for status in ["201", "400", "403", "409", "429", "503"] {
        assert!(operation["responses"].get(status).is_some());
    }
    let result = &spec["components"]["schemas"]["InstallationResult"];
    assert!(!matches_schema(
        &spec,
        result,
        &serde_json::json!({
            "organization_id":"org-1", "administrator_id":"user-1", "password":"unexpected"
        })
    ));
}

#[test]
fn installation_and_invitation_require_distinct_credentials_and_results() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let install = &schemas["InstallationRequest"];
    assert!(!matches_schema(
        &spec,
        install,
        &serde_json::json!({
            "organization_name":"Org", "administrator":{"username":"admin","password":"example"}
        })
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["Bootstrap"],
        &serde_json::json!({
            "installation":"setup_required", "mode":"standalone-admin", "site_name":"Keylo",
            "modules":[], "login_methods":["password"], "api_version":"1", "csrf_token":"token",
            "installation_credential":"example"
        })
    ));
    let accept = &schemas["AcceptInvitation"];
    assert!(!matches_schema(
        &spec,
        accept,
        &serde_json::json!({
            "username":"member", "password":"example"
        })
    ));
    assert!(!matches_schema(
        &spec,
        accept,
        &serde_json::json!({
            "invitation_credential":"example", "username":"member", "password":"example",
            "role_ids":["admin"]
        })
    ));
    for (path, response, code) in [
        ("/installation", "InstallationConflict", "already_installed"),
        (
            "/invitations/accept",
            "InvitationAccountConflict",
            "account_exists",
        ),
    ] {
        let conflict = &spec["paths"][path]["post"]["responses"]["409"];
        let example = &resolve(&spec, conflict)["content"]["application/json"]["example"];
        assert_eq!(example["code"], code);
        assert_eq!(
            resolve(&spec, conflict),
            &spec["components"]["responses"][response]
        );
    }
}

#[test]
fn operation_receipts_and_step_up_are_bound_to_exact_request() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    let key = &schemas["OperationKey"];
    let id = "0195b4e2-0000-7000-8000-000000000001";
    assert!(matches_schema(&spec, key, &serde_json::json!(id)));
    for invalid in ["short", "invalid/key-with-slash", "invalid key with spaces"] {
        assert!(!matches_schema(&spec, key, &serde_json::json!(invalid)));
    }
    assert_eq!(
        spec["components"]["parameters"]["IdempotencyKey"]["schema"],
        spec["components"]["parameters"]["OperationId"]["schema"]
    );
    let receipt = &schemas["Operation"];
    for invalid in [
        serde_json::json!({"operation_id":id,"status":"completed","resource_id":"member-1"}),
        serde_json::json!({"operation_id":id,"status":"failed"}),
        serde_json::json!({"operation_id":id,"status":"processing","error":{}}),
    ] {
        assert!(!matches_schema(&spec, receipt, &invalid));
    }
    assert!(matches_schema(
        &spec,
        receipt,
        &serde_json::json!({
            "operation_id":id,"status":"failed",
            "error":{"code":"last_admin","message":"请保留管理员。","request_id":"req-1"}
        })
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["StepUpRequest"],
        &serde_json::json!({
            "operation":"replaceMemberRoles","code":"123456"
        })
    ));
    assert!(!matches_schema(
        &spec,
        &schemas["StepUpRequired"],
        &serde_json::json!({
            "code":"step_up_required","message":"请验证。","request_id":"req-1"
        })
    ));
}

#[test]
fn role_change_requires_version_idempotency_and_current_authorization() {
    let spec = specification();
    let operation =
        &spec["paths"]["/organizations/{organization_id}/members/{member_id}/roles"]["put"];
    let parameters = operation["parameters"].as_array().unwrap();
    for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
        let parameter = parameters
            .iter()
            .map(|item| resolve(&spec, item))
            .find(|item| item["name"] == name)
            .expect("required header definition");
        assert_eq!(parameter["in"], "header");
        assert_eq!(parameter["required"], name != "X-Step-Up-Proof");
    }
    for code in [
        "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
    ] {
        assert!(operation["responses"].get(code).is_some(), "missing {code}");
    }
    let schema = &spec["components"]["schemas"]["ReplaceRolesRequest"];
    assert!(matches_schema(
        &spec,
        schema,
        &serde_json::json!({"role_ids":["role-1"]})
    ));
    assert!(!matches_schema(
        &spec,
        schema,
        &serde_json::json!({"role_ids":"admin"})
    ));
    assert!(!matches_schema(
        &spec,
        schema,
        &serde_json::json!({"role_ids":[],"organization_id":"other"})
    ));
    assert!(!matches_schema(
        &spec,
        schema,
        &serde_json::json!({"role_ids":["role-1","role-1"]})
    ));
}

#[test]
fn platform_certificate_page_excludes_sensitive_fields() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/certificates"]["get"];
    assert_eq!(
        endpoint["x-required-permission"],
        "platform.private_ca.certificates.read"
    );
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let mut example = response["example"].clone();
    assert!(matches_schema(&spec, &response["schema"], &example));
    example["items"][0]["chain_pem"] = serde_json::json!("unexpected");
    assert!(!matches_schema(&spec, &response["schema"], &example));
}

#[test]
fn platform_trust_domain_page_limits_fields_and_statuses() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/trust-domains"]["get"];
    let parameters = endpoint["parameters"].as_array().unwrap();
    assert_eq!(
        parameters
            .iter()
            .map(|value| resolve(&spec, value)["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["page", "page_size", "status"]
    );
    assert_eq!(
        resolve(&spec, &parameters[2]["schema"])["enum"],
        serde_json::json!(["active", "disabled", "retired"])
    );
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for (field, value) in [
        ("status", "issued"),
        ("organization_id", "other"),
        ("tenant_id", "other"),
        ("created_at", "2026-01-01T00:00:00Z"),
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = serde_json::json!(value);
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
    for schema in ["Session", "SelectedSession"] {
        let permission =
            &spec["components"]["schemas"][schema]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permission,
            &serde_json::json!("platform.private_ca.trust_domains.read")
        ));
    }
}

#[test]
fn platform_certificate_profile_page_preserves_version_and_limits_fields() {
    let spec = specification();
    let endpoint = &spec["paths"]["/platform/certificate-profiles"]["get"];
    assert_eq!(
        endpoint["x-required-permission"],
        "platform.private_ca.profiles.read"
    );
    for name in ["Session", "SelectedSession"] {
        let permissions =
            &spec["components"]["schemas"][name]["properties"]["platform_permissions"]["items"];
        assert!(matches_schema(
            &spec,
            permissions,
            &serde_json::json!("platform.private_ca.profiles.read")
        ));
    }
    let response = &endpoint["responses"]["200"]["content"]["application/json"];
    let example = &response["example"];
    assert!(matches_schema(&spec, &response["schema"], example));
    for (field, value) in [
        ("status", serde_json::json!("disabled")),
        ("version", serde_json::json!(9007199254740993_i64)),
        ("version", serde_json::json!("0")),
        ("profile_type", serde_json::json!("unknown")),
        ("organization_id", serde_json::json!("other")),
        ("tenant_id", serde_json::json!("other")),
    ] {
        let mut invalid = example.clone();
        invalid["items"][0][field] = value;
        assert!(!matches_schema(&spec, &response["schema"], &invalid));
    }
}
