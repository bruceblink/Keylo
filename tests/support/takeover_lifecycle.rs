use super::{database, ensure, Result};

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn takeover_invitation_is_scoped_and_not_a_grant() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(
            "INSERT INTO tenants (id,slug,name) VALUES ('ta','ta','A'),('tb','tb','B');
             INSERT INTO organizations (id,slug,name,kind,tenant_id)
             VALUES ('oa','oa','A','customer','ta');
             INSERT INTO users (id,username,email,user_class)
             VALUES ('issuer','issuer','issuer@example.test','internal_employee');
             INSERT INTO principals (id,principal_type,subject,ref_id,display_name)
             VALUES ('issuer-p','user','user:issuer','issuer','Issuer');",
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        const CREATE: &str = "INSERT INTO tenant_takeover_invitations
            (id,tenant_id,organization_id,recipient,credential_hash,issued_by,expires_at)
            VALUES ($1,$2,'oa','new@example.test',repeat($3,64),'issuer-p',
            statement_timestamp()+$4 * interval '1 hour')";
        for (id, tenant, digit, hours, expected) in [
            ("wrong", "tb", "1", 1, "23503"),
            ("expired", "ta", "2", -1, "23514"),
            ("valid", "ta", "3", 1, ""),
            ("reused", "ta", "3", 1, "23505"),
            ("second", "ta", "4", 1, "23505"),
        ] {
            let result = sqlx::query(CREATE)
                .bind(id)
                .bind(tenant)
                .bind(digit)
                .bind(hours as f64)
                .execute(&admin)
                .await;
            if expected.is_empty() {
                result?;
            } else {
                let err = result.expect_err("invalid invitation accepted");
                ensure!(
                    err.as_database_error().and_then(|e| e.code()).as_deref() == Some(expected)
                );
            }
        }
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_memberships WHERE tenant_id='ta'")
                .fetch_one(&admin)
                .await?;
        ensure!(count == 0);
        verify_terminal_states(&admin).await?;
        let mut tx = runtime.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_takeover_invitations")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(visible == 0);
        let denied = sqlx::query(CREATE)
            .bind("runtime")
            .bind("ta")
            .bind("4")
            .bind(1_f64)
            .execute(&mut *tx)
            .await
            .expect_err("runtime issued an invitation");
        ensure!(denied.as_database_error().and_then(|e| e.code()).as_deref() == Some("42501"));
        tx.rollback().await?;
        Ok(())
    })
    .await
}

async fn verify_terminal_states(admin: &sqlx::PgPool) -> Result<()> {
    let mut tx = admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "UPDATE tenant_takeover_invitations SET revoked_at=statement_timestamp(), revoked_by='issuer-p' WHERE id='valid';
         INSERT INTO users (id,username,email) VALUES ('customer','customer','new@example.test');
         INSERT INTO principals (id,principal_type,subject,ref_id,display_name)
         VALUES ('cp','user','user:customer','customer','Customer');
         INSERT INTO tenant_memberships (tenant_id,principal_id) VALUES ('ta','cp');
         INSERT INTO tenant_takeover_invitations
         (id,tenant_id,organization_id,recipient,credential_hash,issued_by,expires_at)
         VALUES ('replacement','ta','oa','new@example.test',repeat('5',64),'issuer-p',
         statement_timestamp()+interval '1 hour');
         UPDATE tenant_takeover_invitations SET accepted_by='cp', accepted_at=statement_timestamp()
         WHERE id='replacement';"
    )).execute(&mut *tx).await?;
    tx.commit().await?;
    for query in [
        "UPDATE tenant_takeover_invitations SET accepted_by=NULL,accepted_at=NULL WHERE id='replacement'",
        "UPDATE tenant_takeover_invitations SET revoked_by=NULL,revoked_at=NULL WHERE id='valid'",
    ] {
        let err=sqlx::query(query).execute(admin).await.expect_err("closed invitation reopened");
        ensure!(err.as_database_error().and_then(|e| e.code()).as_deref()==Some("23514"));
    }
    Ok(())
}
