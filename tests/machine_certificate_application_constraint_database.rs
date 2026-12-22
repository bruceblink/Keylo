use chrono::{Duration, Utc};
use keylo::db::{
    create_device, create_machine_certificate_application_constraint,
    create_machine_certificate_binding, create_service_client,
    disable_machine_certificate_application_constraint,
    get_machine_certificate_application_constraint, init_db_pool,
    resolve_machine_certificate_application_identity,
    revoke_machine_certificate_application_constraint, run_migrations, CreateDeviceParams,
    CreateServiceClientParams,
};
use keylo::models::{
    CreateMachineCertificateApplicationConstraintParams, CreateMachineCertificateBindingParams,
};
use keylo::mtls_identity::parse_spiffe_uri;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const MIGRATION: &str = include_str!(
    "../migrations/20261225140000_add_machine_certificate_application_constraints.sql"
);

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for machine certificate application acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_organization(pool: &PgPool, suffix: &str, label: &str) -> (String, String) {
    let tenant_id = format!("cert-application-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("Certificate application Tenant {label}"))
    .execute(pool)
    .await
    .expect("create certificate application Tenant");

    let organization_id = format!("cert-application-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("Certificate application Organization {label}"))
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create certificate application organization");
    (tenant_id, organization_id)
}

async fn create_application(
    pool: &PgPool,
    tenant_id: &str,
    organization_id: &str,
    suffix: &str,
) -> String {
    let application_id = format!("cert-application-{suffix}");
    sqlx::query(
        "INSERT INTO applications
            (id, tenant_id, organization_id, slug, name, kind, status)
         VALUES ($1, $2, $3, $4, $5, 'api', 'active')",
    )
    .bind(&application_id)
    .bind(tenant_id)
    .bind(organization_id)
    .bind(format!("cert-application-{suffix}"))
    .bind("Certificate application test")
    .execute(pool)
    .await
    .expect("create certificate application");
    application_id
}

async fn create_service_fixture(pool: &PgPool, suffix: &str, organization_id: &str) -> String {
    let service_id = format!("cert-application-service-{suffix}");
    create_service_client(
        pool,
        CreateServiceClientParams {
            service_id: &service_id,
            service_secret: "CertificateApplicationSecret#123",
            name: "Certificate application service",
            description: None,
            organization_id: Some(organization_id),
            allowed_scopes: &["transport".to_string()],
            allowed_audiences: &["application-api".to_string()],
            integration_type: "internal",
            introspection_allowed: true,
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await
    .expect("create certificate application service");
    sqlx::query_scalar("SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = $1")
        .bind(service_id)
        .fetch_one(pool)
        .await
        .expect("read certificate application service Principal")
}

struct BindingInput {
    principal_id: String,
    organization_id: String,
    workload_path: String,
    uri_san: String,
    certificate_sha256: String,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
}

impl BindingInput {
    fn new(
        principal_id: &str,
        organization_id: &str,
        suffix: &str,
        fingerprint_byte: u8,
        not_before: chrono::NaiveDateTime,
        not_after: chrono::NaiveDateTime,
    ) -> Self {
        let workload_path = format!("/workload/{suffix}");
        let uri_san = parse_spiffe_uri(&format!("spiffe://EXAMPLE.TEST{workload_path}"))
            .expect("synthetic SPIFFE URI must parse")
            .canonical_uri();
        Self {
            principal_id: principal_id.to_owned(),
            organization_id: organization_id.to_owned(),
            workload_path,
            uri_san,
            certificate_sha256: format!("{fingerprint_byte:02x}").repeat(32),
            not_before,
            not_after,
        }
    }

    fn params(&self) -> CreateMachineCertificateBindingParams<'_> {
        CreateMachineCertificateBindingParams {
            principal_id: &self.principal_id,
            organization_id: Some(&self.organization_id),
            trust_domain: "example.test",
            workload_path: &self.workload_path,
            uri_san: &self.uri_san,
            certificate_sha256: &self.certificate_sha256,
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }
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
    .expect("create certificate application RLS role");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("drop certificate application RLS role");
}

async fn scoped_pool(database_url: &str, role: &str) -> PgPool {
    let options = PgConnectOptions::from_str(database_url)
        .expect("parse PostgreSQL URL")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect certificate application RLS role")
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the machine certificate application acceptance step"]
async fn machine_certificate_application_constraints_fail_closed_and_enforce_rls(
) -> anyhow::Result<()> {
    let pool = admin_pool().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("machine certificate application migration must be rerunnable");
    sqlx::query(
        "DROP INDEX IF EXISTS idx_machine_certificate_application_constraints_scope_status",
    )
    .execute(&pool)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("partial machine certificate application migration must converge");

    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, organization_a) = create_organization(&pool, &suffix, "a").await;
    let (tenant_b, organization_b) = create_organization(&pool, &suffix, "b").await;
    let application_a = create_application(&pool, &tenant_a, &organization_a, &suffix).await;
    let application_b =
        create_application(&pool, &tenant_b, &organization_b, &format!("{suffix}-b")).await;
    let device_id = format!("cert-application-device-{suffix}");
    let principal_id = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &device_id,
            display_name: "Certificate application device",
            organization_id: Some(&organization_a),
        },
    )
    .await?
    .principal_id;
    let service_principal_id = create_service_fixture(&pool, &suffix, &organization_a).await;
    let now = Utc::now().naive_utc();
    let binding_input = BindingInput::new(
        &principal_id,
        &organization_a,
        &format!("{suffix}-device"),
        0x41,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let binding = create_machine_certificate_binding(&pool, binding_input.params()).await?;
    let candidate = parse_spiffe_uri(&binding.uri_san).expect("binding URI candidate must parse");
    let constraint = create_machine_certificate_application_constraint(
        &pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &binding.id,
            application_id: &application_a,
            organization_id: &organization_a,
            allowed_scopes: &["read".to_string(), "write".to_string()],
            allowed_audiences: &["application-api".to_string(), "*".to_string()],
        },
    )
    .await?;
    assert_eq!(constraint.tenant_id, tenant_a);

    let resolved = resolve_machine_certificate_application_identity(
        &pool,
        &binding.certificate_sha256,
        &candidate,
        Some(&organization_a),
        &application_a,
        "read",
        "application-api",
    )
    .await?
    .expect("matching certificate application constraint must resolve");
    assert_eq!(resolved.principal_id, principal_id);
    assert_eq!(resolved.application_id, application_a);
    assert_eq!(resolved.constraint_id, constraint.id);
    assert_eq!(resolved.organization_id, organization_a);

    for (organization, application, scope, audience) in [
        (&organization_b, &application_a, "read", "application-api"),
        (&organization_a, &application_b, "read", "application-api"),
        (&organization_a, &application_a, "delete", "application-api"),
    ] {
        assert!(
            resolve_machine_certificate_application_identity(
                &pool,
                &binding.certificate_sha256,
                &candidate,
                Some(organization),
                application,
                scope,
                audience,
            )
            .await?
            .is_none(),
            "mismatched application constraint input must fail closed"
        );
    }
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &binding.certificate_sha256,
            &candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "another-api",
        )
        .await?
        .is_some(),
        "audience wildcard must match any concrete required audience"
    );
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &binding.certificate_sha256,
            &candidate,
            None,
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "platform expected scope cannot resolve tenant application"
    );
    assert!(resolve_machine_certificate_application_identity(
        &pool,
        &binding.certificate_sha256,
        &candidate,
        Some(&organization_a),
        &application_a,
        "*",
        "application-api",
    )
    .await
    .is_err());

    assert!(
        create_machine_certificate_application_constraint(
            &pool,
            CreateMachineCertificateApplicationConstraintParams {
                machine_certificate_binding_id: &binding.id,
                application_id: &application_a,
                organization_id: &organization_a,
                allowed_scopes: &["read".to_string()],
                allowed_audiences: &["application-api".to_string()],
            },
        )
        .await
        .is_err(),
        "one binding/application pair must have one immutable constraint"
    );

    sqlx::query("UPDATE applications SET status = 'disabled' WHERE id = $1")
        .bind(&application_a)
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &binding.certificate_sha256,
            &candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "disabled application must fail closed"
    );
    sqlx::query("UPDATE applications SET status = 'archived' WHERE id = $1")
        .bind(&application_a)
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &binding.certificate_sha256,
            &candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "archived application must fail closed"
    );
    sqlx::query("UPDATE applications SET status = 'active' WHERE id = $1")
        .bind(&application_a)
        .execute(&pool)
        .await?;
    assert!(
        disable_machine_certificate_application_constraint(&pool, &constraint.id, Some("test"))
            .await?
    );
    assert_eq!(
        get_machine_certificate_application_constraint(&pool, &constraint.id)
            .await?
            .expect("disabled constraint must remain readable")
            .revoke_reason
            .as_deref(),
        Some("test")
    );
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &binding.certificate_sha256,
            &candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "disabled constraint must fail closed"
    );

    let service_input = BindingInput::new(
        &service_principal_id,
        &organization_a,
        &format!("{suffix}-service"),
        0x42,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let service_binding = create_machine_certificate_binding(&pool, service_input.params()).await?;
    let service_candidate = parse_spiffe_uri(&service_binding.uri_san).unwrap();
    let service_constraint = create_machine_certificate_application_constraint(
        &pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &service_binding.id,
            application_id: &application_a,
            organization_id: &organization_a,
            allowed_scopes: &["read".to_string()],
            allowed_audiences: &["application-api".to_string()],
        },
    )
    .await?;
    sqlx::query("UPDATE service_clients SET active = FALSE WHERE service_id = $1")
        .bind(format!("cert-application-service-{suffix}"))
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &service_binding.certificate_sha256,
            &service_candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "inactive service must fail closed"
    );
    assert!(
        revoke_machine_certificate_application_constraint(
            &pool,
            &service_constraint.id,
            Some("rotation")
        )
        .await?
    );

    let state_input = BindingInput::new(
        &principal_id,
        &organization_a,
        &format!("{suffix}-state"),
        0x43,
        now - Duration::minutes(1),
        now + Duration::hours(1),
    );
    let state_binding = create_machine_certificate_binding(&pool, state_input.params()).await?;
    let state_candidate = parse_spiffe_uri(&state_binding.uri_san).unwrap();
    let state_constraint = create_machine_certificate_application_constraint(
        &pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &state_binding.id,
            application_id: &application_a,
            organization_id: &organization_a,
            allowed_scopes: &["read".to_string()],
            allowed_audiences: &["application-api".to_string()],
        },
    )
    .await?;
    sqlx::query("UPDATE principals SET active = FALSE WHERE id = $1")
        .bind(&principal_id)
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &state_binding.certificate_sha256,
            &state_candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "inactive device Principal must fail closed"
    );
    sqlx::query("UPDATE principals SET active = TRUE WHERE id = $1")
        .bind(&principal_id)
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE tenants SET status = 'disabled' WHERE id = $1")
        .bind(&tenant_a)
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &state_binding.certificate_sha256,
            &state_candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "inactive Tenant must fail closed"
    );
    sqlx::query("UPDATE tenants SET status = 'active' WHERE id = $1")
        .bind(&tenant_a)
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE machine_certificate_bindings SET status = 'revoked', revoked_at = NOW() WHERE id = $1")
        .bind(&state_binding.id)
        .execute(&pool)
        .await?;
    assert!(
        resolve_machine_certificate_application_identity(
            &pool,
            &state_binding.certificate_sha256,
            &state_candidate,
            Some(&organization_a),
            &application_a,
            "read",
            "application-api",
        )
        .await?
        .is_none(),
        "revoked certificate binding must fail closed"
    );
    assert!(
        disable_machine_certificate_application_constraint(
            &pool,
            &state_constraint.id,
            Some("cleanup")
        )
        .await?
    );

    for (suffix_part, byte, not_before, not_after) in [
        (
            "future-binding",
            0x44,
            now + Duration::hours(1),
            now + Duration::hours(2),
        ),
        (
            "expired-binding",
            0x45,
            now - Duration::hours(2),
            now - Duration::hours(1),
        ),
    ] {
        let validity_input = BindingInput::new(
            &principal_id,
            &organization_a,
            &format!("{suffix}-{suffix_part}"),
            byte,
            not_before,
            not_after,
        );
        let validity_binding =
            create_machine_certificate_binding(&pool, validity_input.params()).await?;
        let validity_candidate = parse_spiffe_uri(&validity_binding.uri_san).unwrap();
        create_machine_certificate_application_constraint(
            &pool,
            CreateMachineCertificateApplicationConstraintParams {
                machine_certificate_binding_id: &validity_binding.id,
                application_id: &application_a,
                organization_id: &organization_a,
                allowed_scopes: &["read".to_string()],
                allowed_audiences: &["application-api".to_string()],
            },
        )
        .await?;
        assert!(
            resolve_machine_certificate_application_identity(
                &pool,
                &validity_binding.certificate_sha256,
                &validity_candidate,
                Some(&organization_a),
                &application_a,
                "read",
                "application-api",
            )
            .await?
            .is_none(),
            "not-before and expired certificate bindings must fail closed"
        );
    }

    let expected_visible: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM machine_certificate_application_constraints WHERE tenant_id = $1",
    )
    .bind(&tenant_a)
    .fetch_one(&pool)
    .await?;

    let role = format!("cert_application_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture = scoped_pool(&database_url, &role).await;
    let mut transaction = fixture.begin().await?;
    sqlx::query("SELECT set_config('keylo.scope', 'tenant', true)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(&tenant_a)
        .execute(&mut *transaction)
        .await?;
    let visible: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM machine_certificate_application_constraints
         WHERE tenant_id = $1",
    )
    .bind(&tenant_a)
    .fetch_one(&mut *transaction)
    .await?;
    assert_eq!(
        visible, expected_visible,
        "Tenant A must see only its retained constraints"
    );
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
    Ok(())
}
