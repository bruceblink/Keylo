use anyhow::{bail, Result};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::models::{TabularUserImportSummary, TabularUserRow, TABULAR_USER_FORMAT};

const CSV_HEADER: &str = "id,username,email,active\n";

fn csv_escape(value: &str) -> String {
    if value
        .bytes()
        .any(|byte| matches!(byte, b',' | b'"' | b'\n' | b'\r'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

pub async fn export_users_csv(pool: &PgPool, actor: &str) -> Result<Vec<u8>> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let rows = sqlx::query(
        "SELECT id, username, email, active
         FROM users
         ORDER BY id",
    )
    .fetch_all(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'user.tabular_export', $2, $3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(actor)
    .bind(format!("format={TABULAR_USER_FORMAT};rows={}", rows.len()))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let mut output = String::with_capacity(CSV_HEADER.len() + rows.len() * 96);
    output.push_str(CSV_HEADER);
    for row in rows {
        let id: String = row.get("id");
        let username: String = row.get("username");
        let email: String = row.get("email");
        let active: bool = row.get("active");
        output.push_str(&csv_escape(&id));
        output.push(',');
        output.push_str(&csv_escape(&username));
        output.push(',');
        output.push_str(&csv_escape(&email));
        output.push(',');
        output.push_str(if active { "true" } else { "false" });
        output.push('\n');
    }
    Ok(output.into_bytes())
}

pub async fn import_users_csv(
    pool: &PgPool,
    rows: &[TabularUserRow],
    dry_run: bool,
    actor: &str,
) -> Result<TabularUserImportSummary> {
    let mut transaction = pool.begin().await?;
    crate::db::set_global_scope(&mut transaction).await?;
    let mut updated = 0usize;
    for row in rows {
        let class = sqlx::query_scalar::<_, String>(
            "SELECT user_class FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(&row.id)
        .fetch_optional(&mut *transaction)
        .await?;
        // 试运行与实际导入共用同一行锁和账号范围，普通账号不由此入口维护。
        if !class
            .as_deref()
            .is_some_and(crate::models::is_managed_user_class)
        {
            bail!("tabular_user_not_found:{}", row.id);
        }
        let result = sqlx::query(
            "UPDATE users
             SET username = $2,
                 email = $3,
                 active = $4,
                 email_verified = CASE WHEN email IS DISTINCT FROM $3 THEN FALSE ELSE email_verified END,
                 updated_at = NOW()
             WHERE id = $1",
        )
        .bind(&row.id)
        .bind(&row.username)
        .bind(&row.email)
        .bind(row.active)
        .execute(&mut *transaction)
        .await?;
        if result.rows_affected() != 1 {
            bail!("tabular_user_not_found:{}", row.id);
        }
        updated += 1;
    }

    if dry_run {
        transaction.rollback().await?;
    } else {
        let detail = format!(
            "format={TABULAR_USER_FORMAT};rows={};dry_run=false",
            rows.len()
        );
        sqlx::query(
            "INSERT INTO audit_logs (id, event_type, actor, detail)
             VALUES ($1, 'user.tabular_import', $2, $3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(detail)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
    }

    Ok(TabularUserImportSummary {
        format: TABULAR_USER_FORMAT,
        dry_run,
        total: rows.len(),
        updated,
    })
}

#[cfg(test)]
#[tokio::test]
#[ignore = "仅使用 TEST_DATABASE_URL 指定的独立 PostgreSQL"]
async fn csv_import_requires_managed_class() -> Result<()> {
    // 单连接临时表覆盖未来分类；整批失败不得留下前面行的更新或成功审计。
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&std::env::var("TEST_DATABASE_URL")?)
        .await?;
    sqlx::raw_sql("CREATE TEMP TABLE users(id text PRIMARY KEY, user_class text NOT NULL,
        username text,email text,active boolean,email_verified boolean,updated_at timestamptz);
        CREATE TEMP TABLE audit_logs(id text,event_type text,actor text,detail text);
        INSERT INTO pg_temp.users(id,user_class,active,email_verified)
        SELECT x,x,true,true FROM unnest(ARRAY['internal_employee','external_customer','individual','unknown']) x;")
        .execute(&pool).await?;
    let row = |id: &str| TabularUserRow {
        id: id.into(),
        username: "new".into(),
        email: format!("{id}@example.invalid"),
        active: false,
    };
    for id in ["individual", "unknown", "missing"] {
        for dry in [true, false] {
            let result =
                import_users_csv(&pool, &[row("internal_employee"), row(id)], dry, "test").await;
            assert_eq!(
                result.expect_err("不应允许导入非托管账号").to_string(),
                format!("tabular_user_not_found:{id}")
            );
        }
    }
    let rows = [row("internal_employee"), row("external_customer")];
    for dry in [true, false] {
        assert_eq!(
            import_users_csv(&pool, &rows, dry, "test").await?.updated,
            2
        );
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM pg_temp.users WHERE NOT active AND NOT email_verified),
            (SELECT count(*) FROM pg_temp.audit_logs WHERE event_type='user.tabular_import')",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(counts, if dry { (0, 0) } else { (2, 1) });
    }
    pool.close().await;
    Ok(())
}
