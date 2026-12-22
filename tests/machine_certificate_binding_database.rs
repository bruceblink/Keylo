use chrono::{Duration, Utc};
use keylo::db::{
    create_device, create_machine_certificate_binding, create_service_client,
    disable_machine_certificate_binding, get_machine_certificate_binding, init_db_pool,
    list_machine_certificate_bindings, lookup_active_machine_certificate_binding,
    lookup_active_machine_certificate_binding_for_candidate,
    machine_certificate_binding_matches_service, revoke_machine_certificate_binding,
    run_migrations, set_tenant_context_for_organization, CreateDeviceParams,
    CreateServiceClientParams,
};
use keylo::models::CreateMachineCertificateBindingParams;
use keylo::mtls_identity::parse_spiffe_uri;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const MIGRATION: &str =
    include_str!("../migrations/20261225120000_add_machine_certificate_bindings.sql");

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for machine certificate acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_organization(pool: &PgPool, suffix: &str, label: &str) -> (String, String) {
    let tenant_id = format!("cert-binding-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("Certificate binding Tenant {label}"))
    .execute(pool)
    .await
    .expect("create certificate binding Tenant");

    let organization_id = format!("cert-binding-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("Certificate binding Organization {label}"))
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create certificate binding organization");
    (tenant_id, organization_id)
}

struct OwnedBindingParams {
    principal_id: String,
    organization_id: Option<String>,
    workload_path: String,
    uri_san: String,
    certificate_sha256: String,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
}

impl OwnedBindingParams {
    fn new(
        principal_id: &str,
        organization_id: Option<&str>,
        name: &str,
        fingerprint_byte: u8,
        not_before: chrono::NaiveDateTime,
        not_after: chrono::NaiveDateTime,
    ) -> Self {
        let workload_path = format!("/workload/{name}");
        let raw_uri = format!("spiffe://EXAMPLE.TEST{workload_path}");
        let uri_san = parse_spiffe_uri(&raw_uri)
            .expect("synthetic SPIFFE URI must parse")
            .canonical_uri();
        let certificate_sha256 = format!("{fingerprint_byte:02x}").repeat(32);
        Self {
            principal_id: principal_id.to_owned(),
            organization_id: organization_id.map(str::to_owned),
            workload_path,
            uri_san,
            certificate_sha256,
            not_before,
            not_after,
        }
    }

    fn params(&self) -> CreateMachineCertificateBindingParams<'_> {
        CreateMachineCertificateBindingParams {
            principal_id: &self.principal_id,
            organization_id: self.organization_id.as_deref(),
            trust_domain: "example.test",
            workload_path: &self.workload_path,
            uri_san: &self.uri_san,
            certificate_sha256: &self.certificate_sha256,
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }
}

async fn create_machine_fixture(
    pool: &PgPool,
    suffix: &str,
    organization_id: Option<&str>,
) -> String {
    let device_id = format!("cert-binding-device-{suffix}");
    create_device(
        pool,
        CreateDeviceParams {
            device_id: &device_id,
            display_name: "Certificate binding device",
            organization_id,
        },
    )
    .await
    .expect("create certificate binding device")
    .principal_id
}

async fn create_service_fixture(
    pool: &PgPool,
    suffix: &str,
    organization_id: Option<&str>,
) -> String {
    let service_id = format!("cert-binding-service-{suffix}");
    let scopes = vec!["authorization".to_string()];
    let audiences = vec!["admin-backend".to_string()];
    create_service_client(
        pool,
        CreateServiceClientParams {
            service_id: &service_id,
            service_secret: "CertificateBindingSecret#123",
            name: "Certificate binding service",
            description: None,
            organization_id,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
            integration_type: "internal",
            introspection_allowed: true,
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await
    .expect("create certificate binding service");
    sqlx::query_scalar("SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = $1")
        .bind(service_id)
        .fetch_one(pool)
        .await
        .expect("read certificate binding service Principal")
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
         GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("create certificate binding RLS role");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("drop certificate binding RLS role");
}

async fn scoped_pool(database_url: &str, role: &str) -> PgPool {
    let options = PgConnectOptions::from_str(database_url)
        .expect("parse PostgreSQL URL")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect certificate binding RLS role")
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the machine certificate acceptance step"]
async fn machine_certificate_bindings_enforce_scope_rotation_and_rls() -> anyhow::Result<()> {
    let pool = admin_pool().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("machine certificate migration must be rerunnable");

    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, organization_a) = create_organization(&pool, &suffix, "a").await;
    let (tenant_b, organization_b) = create_organization(&pool, &suffix, "b").await;
    let platform_device = create_machine_fixture(&pool, &format!("platform-{suffix}"), None).await;
    let organization_device = create_machine_fixture(
        &pool,
        &format!("organization-{suffix}"),
        Some(&organization_a),
    )
    .await;
    let organization_service = create_service_fixture(
        &pool,
        &format!("organization-{suffix}"),
        Some(&organization_a),
    )
    .await;

    let now = Utc::now().naive_utc();
    let platform_params = OwnedBindingParams::new(
        &platform_device,
        None,
        &format!("platform-{suffix}"),
        0x11,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let platform_binding = create_machine_certificate_binding(&pool, platform_params.params())
        .await
        .expect("platform certificate binding must succeed");
    assert_eq!(platform_binding.tenant_id, None);
    assert_eq!(platform_binding.organization_id, None);

    let organization_params = OwnedBindingParams::new(
        &organization_device,
        Some(&organization_a),
        &format!("organization-{suffix}"),
        0x22,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let organization_binding =
        create_machine_certificate_binding(&pool, organization_params.params())
            .await
            .expect("organization certificate binding must succeed");
    assert_eq!(
        organization_binding.tenant_id.as_deref(),
        Some(tenant_a.as_str())
    );
    assert_eq!(
        organization_binding.organization_id.as_deref(),
        Some(organization_a.as_str())
    );
    let organization_candidate =
        parse_spiffe_uri(&organization_binding.uri_san).expect("binding URI candidate must parse");
    let resolved_organization = lookup_active_machine_certificate_binding_for_candidate(
        &pool,
        &organization_binding.certificate_sha256,
        &organization_candidate,
        Some(&organization_a),
    )
    .await?
    .expect("matching candidate must resolve the stable organization Principal");
    assert_eq!(resolved_organization.principal_id, organization_device);
    assert!(
        lookup_active_machine_certificate_binding_for_candidate(
            &pool,
            &organization_binding.certificate_sha256,
            &organization_candidate,
            Some(&organization_b),
        )
        .await?
        .is_none(),
        "cross-organization candidate resolution must fail closed"
    );

    let service_params = OwnedBindingParams::new(
        &organization_service,
        Some(&organization_a),
        &format!("service-{suffix}"),
        0x33,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let service_binding = create_machine_certificate_binding(&pool, service_params.params())
        .await
        .expect("organization service certificate binding must succeed");
    assert_eq!(service_binding.principal_id, organization_service);

    let mismatched_candidate = parse_spiffe_uri("spiffe://example.test/workload/other")
        .expect("mismatched candidate must parse");
    assert!(
        lookup_active_machine_certificate_binding_for_candidate(
            &pool,
            &service_binding.certificate_sha256,
            &mismatched_candidate,
            Some(&organization_a),
        )
        .await?
        .is_none(),
        "candidate URI mismatch must fail closed"
    );

    let duplicate_params = OwnedBindingParams::new(
        &platform_device,
        None,
        &format!("duplicate-{suffix}"),
        0x11,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    assert!(
        create_machine_certificate_binding(&pool, duplicate_params.params())
            .await
            .is_err(),
        "certificate fingerprint must be unique"
    );

    let rotation_params = OwnedBindingParams::new(
        &organization_device,
        Some(&organization_a),
        &format!("rotation-{suffix}"),
        0x44,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let rotation = create_machine_certificate_binding(&pool, rotation_params.params())
        .await
        .expect("certificate rotation must preserve Principal");
    assert_eq!(rotation.principal_id, organization_binding.principal_id);
    assert!(
        revoke_machine_certificate_binding(&pool, &organization_binding.id, Some("rotation"))
            .await?
    );
    assert!(lookup_active_machine_certificate_binding(
        &pool,
        &organization_binding.certificate_sha256
    )
    .await?
    .is_none());
    assert!(disable_machine_certificate_binding(&pool, &rotation.id, Some("disabled")).await?);
    assert!(
        lookup_active_machine_certificate_binding(&pool, &rotation.certificate_sha256)
            .await?
            .is_none()
    );

    let expired_params = OwnedBindingParams::new(
        &platform_device,
        None,
        &format!("expired-{suffix}"),
        0x55,
        now - Duration::hours(2),
        now - Duration::hours(1),
    );
    let expired = create_machine_certificate_binding(&pool, expired_params.params())
        .await
        .expect("expired binding may be retained as history");
    assert!(
        lookup_active_machine_certificate_binding(&pool, &expired.certificate_sha256)
            .await?
            .is_none()
    );

    let cross_scope_params = OwnedBindingParams::new(
        &organization_device,
        Some(&organization_b),
        &format!("cross-scope-{suffix}"),
        0x66,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    assert!(
        create_machine_certificate_binding(&pool, cross_scope_params.params())
            .await
            .is_err(),
        "cross-organization binding must fail closed"
    );

    sqlx::query("UPDATE principals SET active = FALSE WHERE id = $1")
        .bind(&platform_device)
        .execute(&pool)
        .await?;
    let inactive_params = OwnedBindingParams::new(
        &platform_device,
        None,
        &format!("inactive-{suffix}"),
        0x77,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    assert!(
        create_machine_certificate_binding(&pool, inactive_params.params())
            .await
            .is_err(),
        "inactive Principal binding must fail closed"
    );
    sqlx::query("UPDATE principals SET active = TRUE WHERE id = $1")
        .bind(&platform_device)
        .execute(&pool)
        .await?;

    sqlx::query("UPDATE organizations SET status = 'disabled' WHERE id = $1")
        .bind(&organization_a)
        .execute(&pool)
        .await?;
    let disabled_org_params = OwnedBindingParams::new(
        &organization_device,
        Some(&organization_a),
        &format!("disabled-org-{suffix}"),
        0x88,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    assert!(
        create_machine_certificate_binding(&pool, disabled_org_params.params())
            .await
            .is_err(),
        "disabled organization binding must fail closed"
    );
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(&organization_a)
        .execute(&pool)
        .await?;

    let role = format!("cert_binding_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture = scoped_pool(&database_url, &role).await;
    let mut transaction = fixture.begin().await?;
    set_tenant_context_for_organization(&mut transaction, &organization_device, &organization_a)
        .await?;
    let visible_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM machine_certificate_bindings WHERE tenant_id = $1")
            .bind(&tenant_a)
            .fetch_all(&mut *transaction)
            .await?;
    assert!(visible_ids.contains(&organization_binding.id));
    assert!(visible_ids.contains(&service_binding.id));
    assert!(visible_ids.contains(&rotation.id));
    transaction.commit().await?;
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(&fixture)
    .await?;
    assert!(
        scope.is_none() && tenant.is_none(),
        "scope must clear after commit"
    );
    fixture.close().await;
    drop_fixture_role(&pool, &role).await;

    let tenant_b_visible: Vec<String> =
        sqlx::query_scalar("SELECT id FROM machine_certificate_bindings WHERE tenant_id = $1")
            .bind(&tenant_b)
            .fetch_all(&pool)
            .await?;
    assert!(tenant_b_visible.is_empty());
    assert!(get_machine_certificate_binding(&pool, &platform_binding.id)
        .await?
        .is_some());
    let platform_bindings = list_machine_certificate_bindings(&pool, None).await?;
    assert!(platform_bindings
        .iter()
        .any(|binding| binding.id == platform_binding.id));
    assert!(platform_bindings
        .iter()
        .any(|binding| binding.id == expired.id));
    let organization_bindings =
        list_machine_certificate_bindings(&pool, Some(&organization_a)).await?;
    assert!(organization_bindings
        .iter()
        .any(|binding| binding.id == organization_binding.id));
    assert!(organization_bindings
        .iter()
        .any(|binding| binding.id == service_binding.id));
    assert!(organization_bindings
        .iter()
        .any(|binding| binding.id == rotation.id));
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the certificate-bound acceptance step"]
async fn service_certificate_binding_matches_exact_identity_and_lifecycle() -> anyhow::Result<()> {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let service_id = format!("cert-binding-service-{suffix}");
    let principal_id = create_service_fixture(&pool, &suffix, None).await;
    let now = Utc::now().naive_utc();
    let params = OwnedBindingParams::new(
        &principal_id,
        None,
        &format!("service-match-{suffix}"),
        0x61,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let binding = create_machine_certificate_binding(&pool, params.params()).await?;
    let candidate = parse_spiffe_uri(&binding.uri_san).expect("binding URI must parse");
    assert!(
        machine_certificate_binding_matches_service(
            &pool,
            &service_id,
            &binding.certificate_sha256,
            &candidate,
        )
        .await?
    );

    let wrong_candidate = parse_spiffe_uri("spiffe://example.test/workload/other")
        .expect("wrong candidate must parse");
    assert!(
        !machine_certificate_binding_matches_service(
            &pool,
            &service_id,
            &binding.certificate_sha256,
            &wrong_candidate,
        )
        .await?
    );

    revoke_machine_certificate_binding(&pool, &binding.id, Some("acceptance")).await?;
    assert!(
        !machine_certificate_binding_matches_service(
            &pool,
            &service_id,
            &binding.certificate_sha256,
            &candidate,
        )
        .await?
    );
    Ok(())
}
