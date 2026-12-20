//! K4 source inventory acceptance for Axum route declarations.
//!
//! The inventory records source declarations for review. It does not grant
//! access or replace runtime authorization checks.

use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const INVENTORY_JSON: &str = include_str!("../docs/design/fixtures/K4_ROUTE_SOURCE_INVENTORY.json");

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

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SourceDeclaration {
    source_path: String,
    line_number: usize,
    declaration_text: String,
}

fn inventory() -> RouteSourceInventory {
    serde_json::from_str(INVENTORY_JSON).expect("K4 route source inventory must be valid JSON")
}

fn source_paths() -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from("src/startup.rs")];
    let mut route_paths = fs::read_dir("src/routes")
        .expect("src/routes must exist")
        .map(|entry| {
            entry
                .expect("route directory entry must be readable")
                .path()
        })
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .filter(|path| path.file_name().is_none_or(|name| name != "department.rs"))
        .collect::<Vec<_>>();
    route_paths.sort();
    paths.extend(route_paths);
    paths
}

fn scan_source_declarations() -> BTreeSet<SourceDeclaration> {
    source_paths()
        .into_iter()
        .flat_map(|path| {
            let source_path = path.to_string_lossy().replace('\\', "/");
            let source = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {source_path}: {error}"));
            source
                .lines()
                .enumerate()
                .filter(|(_, line)| line.contains(".route("))
                .map(|(index, line)| SourceDeclaration {
                    source_path: source_path.clone(),
                    line_number: index + 1,
                    declaration_text: line.trim().to_owned(),
                })
                .collect::<Vec<_>>()
                .into_iter()
        })
        .collect()
}

fn inventory_declarations(inventory: &RouteSourceInventory) -> BTreeSet<SourceDeclaration> {
    inventory
        .entries
        .iter()
        .map(|entry| SourceDeclaration {
            source_path: entry.source_path.clone(),
            line_number: entry.line_number,
            declaration_text: entry.declaration_text.clone(),
        })
        .collect()
}

#[test]
fn source_inventory_covers_every_axum_route_declaration() {
    let inventory = inventory();
    assert_eq!(inventory.schema_version, 1);
    assert_eq!(inventory.scope, "source_route_declarations");
    assert_eq!(inventory.route_declaration_count, inventory.entries.len());

    let expected = scan_source_declarations();
    let actual = inventory_declarations(&inventory);
    assert_eq!(inventory.route_declaration_count, expected.len());
    assert_eq!(actual, expected, "route source inventory is stale");
}

#[test]
fn source_inventory_entries_have_valid_files_and_line_numbers() {
    let inventory = inventory();
    let mut identities = BTreeSet::new();

    for entry in &inventory.entries {
        let source_path = Path::new(&entry.source_path);
        assert!(!source_path.is_absolute(), "source path must be relative");
        assert!(
            source_path.is_file(),
            "missing source file: {}",
            entry.source_path
        );
        assert!(
            identities.insert((entry.source_path.clone(), entry.line_number)),
            "duplicate source declaration identity: {}:{}",
            entry.source_path,
            entry.line_number
        );

        let source = fs::read_to_string(source_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", entry.source_path));
        let line = source
            .lines()
            .nth(entry.line_number.saturating_sub(1))
            .unwrap_or_else(|| {
                panic!(
                    "line {} missing from {}",
                    entry.line_number, entry.source_path
                )
            });
        assert!(
            line.contains(".route("),
            "inventory entry is not a route declaration: {}:{}",
            entry.source_path,
            entry.line_number
        );
        assert_eq!(
            line.trim(),
            entry.declaration_text,
            "inventory declaration text is stale at {}:{}",
            entry.source_path,
            entry.line_number
        );
    }
}
