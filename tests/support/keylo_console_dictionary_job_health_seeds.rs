//! Synthetic task rows used by the isolated PostgreSQL health acceptance.

use chrono::Duration;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Import,
    Export,
}

impl Kind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Import => "dictionary_csv_import",
            Self::Export => "dictionary_csv_export",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Seed<'a> {
    pub(super) organization: &'a str,
    pub(super) actor: &'a str,
    pub(super) principal: &'a str,
    pub(super) kind: Kind,
    pub(super) status: &'a str,
    pub(super) error: Option<&'a str>,
    pub(super) age: Duration,
}

#[derive(Clone, Copy)]
pub(super) struct Actors<'a> {
    pub(super) admin: &'a str,
    pub(super) admin_principal: &'a str,
    pub(super) member: &'a str,
    pub(super) member_principal: &'a str,
}

pub(super) fn job<'a>(
    organization: &'a str,
    actor: &'a str,
    principal: &'a str,
    kind: Kind,
    status: &'a str,
    error: Option<&'a str>,
    age: Duration,
) -> Seed<'a> {
    Seed {
        organization,
        actor,
        principal,
        kind,
        status,
        error,
        age,
    }
}

pub(super) fn current_exports<'a>(org: &'a str, actors: Actors<'a>) -> Vec<Seed<'a>> {
    vec![
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "queued",
            None,
            Duration::hours(1),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "running",
            None,
            Duration::hours(2),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "succeeded",
            None,
            Duration::hours(3),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "failed",
            Some("source_changed"),
            Duration::hours(4),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "failed",
            Some("attempts_exhausted"),
            Duration::hours(5),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "cancelled",
            None,
            Duration::hours(6),
        ),
        job(
            org,
            actors.member,
            actors.member_principal,
            Kind::Export,
            "succeeded",
            None,
            Duration::hours(7),
        ),
    ]
}

pub(super) fn current_imports<'a>(org: &'a str, actors: Actors<'a>) -> Vec<Seed<'a>> {
    vec![
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "queued",
            None,
            Duration::hours(1),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "succeeded",
            None,
            Duration::hours(2),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "failed",
            Some("permission_denied"),
            Duration::hours(3),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "failed",
            Some("invalid_import_file"),
            Duration::hours(4),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "cancelled",
            None,
            Duration::hours(5),
        ),
    ]
}

pub(super) fn previous_jobs<'a>(org: &'a str, actors: Actors<'a>) -> Vec<Seed<'a>> {
    vec![
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "failed",
            Some("permission_denied"),
            Duration::days(40),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "succeeded",
            None,
            Duration::days(40),
        ),
        job(
            org,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "succeeded",
            None,
            Duration::days(100),
        ),
    ]
}

pub(super) fn foreign_jobs<'a>(
    same_tenant: &'a str,
    foreign_tenant: &'a str,
    actors: Actors<'a>,
) -> Vec<Seed<'a>> {
    vec![
        job(
            same_tenant,
            actors.admin,
            actors.admin_principal,
            Kind::Import,
            "succeeded",
            None,
            Duration::hours(1),
        ),
        job(
            foreign_tenant,
            actors.admin,
            actors.admin_principal,
            Kind::Export,
            "failed",
            Some("source_changed"),
            Duration::hours(1),
        ),
    ]
}
