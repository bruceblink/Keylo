//! K4 route method/path review evidence.
//!
//! This test reads the source inventory and the current route source. It only
//! checks that each inventory entry exposes an Axum method and a quoted path;
//! it does not execute a router or grant authorization.

use keylo::api_registry::candidate_registry;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const INVENTORY_JSON: &str = include_str!("../docs/design/fixtures/K4_ROUTE_SOURCE_INVENTORY.json");
const EXPECTED_ROUTE_DECLARATIONS: usize = 314;
const EXPECTED_METHOD_DECLARATIONS: usize = 342;
const EXPECTED_UNIQUE_METHOD_PATH_PAIRS: usize = 340;
const MAX_LINES_AFTER_DECLARATION: usize = 8;

const AXUM_METHODS: [(&str, &str); 6] = [
    ("get", "GET"),
    ("head", "HEAD"),
    ("post", "POST"),
    ("put", "PUT"),
    ("patch", "PATCH"),
    ("delete", "DELETE"),
];

#[derive(Debug, Deserialize)]
struct RouteSourceInventory {
    schema_version: u32,
    scope: String,
    route_declaration_count: usize,
    entries: Vec<RouteSourceEntry>,
}

#[derive(Debug, Deserialize)]
struct RouteSourceEntry {
    source_path: String,
    line_number: usize,
    declaration_text: String,
}

#[derive(Debug)]
struct ObservedRoute {
    method: &'static str,
    path: String,
    source_path: String,
    line_number: usize,
    declaration_text: String,
}

fn inventory() -> RouteSourceInventory {
    serde_json::from_str(INVENTORY_JSON).expect("K4 route source inventory must be valid JSON")
}

/// Return the balanced `.route(...)` call when it closes in the bounded window.
/// For the two test-only inline closures that exceed the window, return the
/// bounded prefix so the path and Axum method remain reviewable without reading
/// unrelated source below the configured limit.
fn bounded_route_call(source_path: &str, line_number: usize) -> String {
    let source = fs::read_to_string(source_path)
        .unwrap_or_else(|error| panic!("read {source_path}: {error}"));
    let lines = source.lines().collect::<Vec<_>>();
    let line_index = line_number
        .checked_sub(1)
        .unwrap_or_else(|| panic!("line number must be positive: {source_path}:{line_number}"));
    assert!(
        line_index < lines.len(),
        "line {} missing from {}",
        line_number,
        source_path
    );
    assert!(
        lines[line_index].contains(".route("),
        "inventory line is not a .route( declaration: {source_path}:{line_number}"
    );

    let window_end = (line_index + MAX_LINES_AFTER_DECLARATION + 1).min(lines.len());
    let window = lines[line_index..window_end].join("\n");
    let route_start = window
        .find(".route(")
        .unwrap_or_else(|| panic!("missing .route( at {source_path}:{line_number}"));
    let route_window = &window[route_start..];

    if let Some(end) = balanced_route_end(route_window) {
        return route_window[..end].to_owned();
    }

    // Keep an incomplete long call from absorbing a later declaration if a
    // source edit adds another route inside this bounded review window.
    let route_prefix_len = ".route(".len();
    let next_route = route_window[route_prefix_len..]
        .find(".route(")
        .map(|offset| route_prefix_len + offset)
        .unwrap_or(route_window.len());
    route_window[..next_route].to_owned()
}

fn balanced_route_end(route_call: &str) -> Option<usize> {
    let open = route_call.find('(')?;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for (offset, character) in route_call[open..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }

        match character {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open + offset + character.len_utf8());
                }
            }
            _ => {}
        }
    }

    None
}

fn quoted_path(route_call: &str) -> Option<String> {
    let open = route_call.find(".route(")? + ".route(".len();
    let mut quote_start = None;
    let mut escaped = false;

    for (offset, character) in route_call[open..].char_indices() {
        if let Some(start) = quote_start {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                return Some(route_call[open + start..open + offset].to_owned());
            }
        } else if character == '"' {
            quote_start = Some(offset + character.len_utf8());
        }
    }

    None
}

fn method_tokens(route_call: &str) -> Vec<&'static str> {
    let bytes = route_call.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while index < bytes.len() {
        let character = route_call[index..]
            .chars()
            .next()
            .expect("route call index must be on a character boundary");

        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            index += character.len_utf8();
            continue;
        }

        if character == '"' {
            in_string = true;
            index += character.len_utf8();
            continue;
        }

        if character.is_ascii_alphabetic() || character == '_' {
            let start = index;
            index += character.len_utf8();
            while index < bytes.len() {
                let next = route_call[index..]
                    .chars()
                    .next()
                    .expect("route call index must be on a character boundary");
                if !(next.is_ascii_alphanumeric() || next == '_') {
                    break;
                }
                index += next.len_utf8();
            }

            let identifier = &route_call[start..index];
            if let Some((_, method)) = AXUM_METHODS.iter().find(|(token, _)| *token == identifier) {
                if route_call[index..].trim_start().starts_with('(') {
                    tokens.push(*method);
                }
            }
            continue;
        }

        index += character.len_utf8();
    }

    tokens
}

fn observed_routes() -> Vec<ObservedRoute> {
    let inventory = inventory();
    assert_eq!(inventory.schema_version, 1);
    assert_eq!(inventory.scope, "source_route_declarations");
    assert_eq!(
        inventory.route_declaration_count,
        EXPECTED_ROUTE_DECLARATIONS
    );
    assert_eq!(inventory.entries.len(), EXPECTED_ROUTE_DECLARATIONS);

    let mut observed = Vec::new();
    for entry in &inventory.entries {
        let route_call = bounded_route_call(&entry.source_path, entry.line_number);
        let path = quoted_path(&route_call).unwrap_or_else(|| {
            panic!(
                "route declaration must contain a quoted path: {}:{}",
                entry.source_path, entry.line_number
            )
        });
        assert!(
            path.starts_with('/'),
            "route path must start with '/': {}:{} -> {path}",
            entry.source_path,
            entry.line_number
        );

        let methods = method_tokens(&route_call);
        assert!(
            !methods.is_empty(),
            "route declaration must contain an Axum method: {}:{}",
            entry.source_path,
            entry.line_number
        );
        observed.extend(methods.into_iter().map(|method| ObservedRoute {
            method,
            path: path.clone(),
            source_path: entry.source_path.clone(),
            line_number: entry.line_number,
            declaration_text: entry.declaration_text.clone(),
        }));
    }

    observed
}

fn method_path_counts(routes: &[ObservedRoute]) -> BTreeMap<(&'static str, String), usize> {
    let mut counts = BTreeMap::new();
    for route in routes {
        *counts
            .entry((route.method, route.path.clone()))
            .or_insert(0) += 1;
    }
    counts
}

fn matching<'a>(routes: &'a [ObservedRoute], method: &str, path: &str) -> Vec<&'a ObservedRoute> {
    routes
        .iter()
        .filter(|route| route.method == method && route.path == path)
        .collect()
}

#[test]
fn every_inventory_route_has_a_method_and_quoted_path() {
    let routes = observed_routes();
    let counts = method_path_counts(&routes);
    let unique_pairs = counts.keys().collect::<BTreeSet<_>>();

    assert_eq!(routes.len(), EXPECTED_METHOD_DECLARATIONS);
    assert_eq!(unique_pairs.len(), EXPECTED_UNIQUE_METHOD_PATH_PAIRS);
}

#[test]
fn private_ca_routes_match_registered_operations() {
    let routes = observed_routes();
    let registry = candidate_registry().expect("candidate registry must validate");
    let private_ca_routes = routes
        .iter()
        .filter(|route| route.source_path == "src/routes/private_ca.rs")
        .collect::<Vec<_>>();
    let private_ca_entries = registry
        .entries
        .iter()
        .filter(|entry| entry.source_path == "src/routes/private_ca.rs")
        .collect::<Vec<_>>();
    assert_eq!(private_ca_routes.len(), 18);
    assert_eq!(private_ca_entries.len(), private_ca_routes.len());

    let source_pairs = private_ca_routes
        .iter()
        .map(|route| (route.method, route.path.as_str()))
        .collect::<BTreeSet<_>>();
    let operation_pairs = private_ca_entries
        .iter()
        .map(|entry| (entry.method.as_str(), entry.path_template.as_str()))
        .collect::<BTreeSet<_>>();
    assert_eq!(source_pairs.len(), private_ca_routes.len());
    assert_eq!(operation_pairs.len(), private_ca_entries.len());
    assert_eq!(source_pairs, operation_pairs);

    for route in private_ca_routes {
        let matching_entries = private_ca_entries
            .iter()
            .filter(|entry| {
                entry.method.as_str() == route.method && entry.path_template == route.path
            })
            .collect::<Vec<_>>();
        assert_eq!(matching_entries.len(), 1, "{} {}", route.method, route.path);
        let entry = matching_entries[0];
        assert_eq!(entry.mount_constructor, "human_admin_private_ca_routes");
        assert!(
            bounded_route_call(&route.source_path, route.line_number)
                .contains(&entry.route_declaration),
            "{} must match the source route at line {}",
            entry.operation_id,
            route.line_number
        );
    }
}

#[test]
fn private_acme_routes_match_registered_operations_including_explicit_head() {
    let routes = observed_routes();
    let registry = candidate_registry().expect("candidate registry must validate");
    let acme_routes = routes
        .iter()
        .filter(|route| route.source_path == "src/routes/private_acme.rs")
        .collect::<Vec<_>>();
    let acme_entries = registry
        .entries
        .iter()
        .filter(|entry| entry.source_path == "src/routes/private_acme.rs")
        .collect::<Vec<_>>();
    assert_eq!(acme_routes.len(), 11);
    assert_eq!(acme_entries.len(), acme_routes.len());

    let source_pairs = acme_routes
        .iter()
        .map(|route| (route.method, route.path.as_str()))
        .collect::<BTreeSet<_>>();
    let registry_pairs = acme_entries
        .iter()
        .map(|entry| (entry.method.as_str(), entry.path_template.as_str()))
        .collect::<BTreeSet<_>>();
    assert_eq!(source_pairs, registry_pairs);

    for route in acme_routes {
        let matching = acme_entries
            .iter()
            .filter(|entry| {
                entry.method.as_str() == route.method && entry.path_template == route.path
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{} {}", route.method, route.path);
        assert_eq!(matching[0].mount_constructor, "private_acme_routes");
        assert_eq!(matching[0].access_type.as_str(), "public");
        assert!(bounded_route_call(&route.source_path, route.line_number)
            .contains(&matching[0].route_declaration));
    }
    assert_eq!(matching(&routes, "HEAD", "/acme/new-nonce").len(), 1);
}

#[test]
fn private_acme_dns_grant_routes_match_registered_operations() {
    let routes = observed_routes();
    let registry = candidate_registry().expect("candidate registry must validate");
    let grant_routes = routes
        .iter()
        .filter(|route| route.source_path == "src/routes/private_acme_admin.rs")
        .collect::<Vec<_>>();
    let grant_entries = registry
        .entries
        .iter()
        .filter(|entry| entry.source_path == "src/routes/private_acme_admin.rs")
        .collect::<Vec<_>>();
    assert_eq!(grant_routes.len(), 2);
    assert_eq!(grant_entries.len(), grant_routes.len());

    let source_pairs = grant_routes
        .iter()
        .map(|route| (route.method, route.path.as_str()))
        .collect::<BTreeSet<_>>();
    let registry_pairs = grant_entries
        .iter()
        .map(|entry| (entry.method.as_str(), entry.path_template.as_str()))
        .collect::<BTreeSet<_>>();
    assert_eq!(source_pairs, registry_pairs);
    for route in grant_routes {
        let matching = grant_entries
            .iter()
            .filter(|entry| {
                entry.method.as_str() == route.method && entry.path_template == route.path
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "{} {}", route.method, route.path);
        assert_eq!(
            matching[0].mount_constructor,
            "human_admin_private_acme_dns_grant_routes"
        );
        assert_eq!(matching[0].access_type.as_str(), "admin");
        assert!(bounded_route_call(&route.source_path, route.line_number)
            .contains(&matching[0].route_declaration));
    }
}

#[test]
fn duplicate_method_path_pairs_are_explicit_and_limited() {
    let routes = observed_routes();
    let counts = method_path_counts(&routes);
    let duplicate_pairs = counts
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|((method, path), count)| ((*method, path.as_str()), *count))
        .collect::<BTreeSet<_>>();

    assert_eq!(
        duplicate_pairs,
        BTreeSet::from([(("GET", "/protected"), 2), (("POST", "/v1/auth/token"), 2),])
    );

    let protected = matching(&routes, "GET", "/protected");
    assert_eq!(protected.len(), 2);
    assert!(protected
        .iter()
        .any(|route| { route.source_path == "src/startup.rs" && route.line_number == 352 }));
    assert!(protected
        .iter()
        .any(|route| { route.source_path == "src/startup.rs" && route.line_number == 396 }));

    let token = matching(&routes, "POST", "/v1/auth/token");
    assert_eq!(token.len(), 2);
    assert!(token.iter().any(|route| {
        route.source_path == "src/routes/auth.rs"
            && route.line_number == 100
            && route.declaration_text == ".route(\"/v1/auth/token\", post(auth_token))"
    }));
    assert!(token.iter().any(|route| {
        route.source_path == "src/routes/oauth.rs"
            && route.line_number == 2394
            && route.declaration_text
                == ".route(\"/v1/auth/token\", post(crate::handlers::auth_token))"
    }));
}
