use super::removes_last;

#[test]
fn only_the_last_eligible_target_is_protected() {
    let one = vec!["principal-1".to_owned()];
    let two = vec!["principal-1".to_owned(), "principal-2".to_owned()];
    assert!(removes_last(&one, "principal-1"));
    assert!(!removes_last(&one, "other"));
    assert!(!removes_last(&two, "principal-1"));
    assert!(!removes_last(&[], "principal-1"));
}

#[tokio::test]
#[ignore = "仅使用 TEST_DATABASE_URL 指定的独立 PostgreSQL"]
async fn account_status_requires_managed_class() -> anyhow::Result<()> {
    use super::{check, sessions::LoginPolicy, GuardResult};
    use sqlx::Connection;
    let mut db = sqlx::PgConnection::connect(&std::env::var("TEST_DATABASE_URL")?).await?;
    let mut tx = db.begin().await?;
    // 临时表模拟未来账号分类，不改写正式迁移或现有账号。
    sqlx::query("CREATE TEMP TABLE users(id text PRIMARY KEY, user_class text, active boolean) ON COMMIT DROP").execute(&mut *tx).await?;
    sqlx::query(
        "CREATE TEMP TABLE principals(id text, ref_id text, principal_type text) ON COMMIT DROP",
    )
    .execute(&mut *tx)
    .await?;
    let login = LoginPolicy {
        require_admin_mfa: true,
        totp_available: true,
    };
    for class in [
        "individual",
        "unknown",
        "internal_employee",
        "external_customer",
    ] {
        sqlx::query("INSERT INTO pg_temp.users VALUES ($1,$1,false)")
            .bind(class)
            .execute(&mut *tx)
            .await?;
        let decision = check(&mut tx, class, true, login).await?;
        if matches!(class, "individual" | "unknown") {
            assert!(matches!(decision, GuardResult::NotFound));
            sqlx::query("UPDATE pg_temp.users SET active=true WHERE id=$1")
                .bind(class)
                .execute(&mut *tx)
                .await?;
            assert!(matches!(
                check(&mut tx, class, false, login).await?,
                GuardResult::NotFound
            ));
        } else {
            assert!(matches!(decision, GuardResult::Ready));
        }
    }
    tx.rollback().await?;
    Ok(())
}
