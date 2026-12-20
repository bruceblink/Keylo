//! K5 PostgreSQL policy-version persistence vectors.

use anyhow::Result;
use keylo::abac_policy::{AttributeValue, Attributes, Decision, EvaluationBudget, Expr, Policy};
use keylo::db::{
    create_policy_draft, evaluate_published_policy, get_policy_version, init_db_pool,
    publish_policy_version, rollback_policy_version, run_migrations,
};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for K5 policy persistence");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool).await.expect("apply migrations");
    run_migrations(&pool)
        .await
        .expect("rerun migrations must be idempotent");
    pool
}

fn policy(policy_id: &str, attribute: &str) -> Policy {
    Policy::new(
        policy_id,
        vec![],
        vec![Expr::Eq {
            attribute: attribute.to_owned(),
            value: AttributeValue::Bool(true),
        }],
    )
    .expect("policy must be valid")
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K5 Rust acceptance step"]
async fn persists_policy_versions_and_evaluates_published_policy() -> Result<()> {
    let pool = test_pool().await;
    let policy_id = format!("k5.persistence.{}", Uuid::new_v4());
    let first = create_policy_draft(&pool, &policy(&policy_id, "subject.active")).await?;
    assert_eq!(first, 1);
    let persisted = get_policy_version(&pool, &policy_id, first).await?;
    assert_eq!(persisted.state, "draft");
    assert_eq!(persisted.policy.id, policy_id);

    publish_policy_version(&pool, &policy_id, first).await?;
    let attributes = Attributes::new().with("subject.active", AttributeValue::Bool(true));
    let (version, outcome) =
        evaluate_published_policy(&pool, &policy_id, &attributes, EvaluationBudget::default())
            .await?;
    assert_eq!(version, first);
    assert_eq!(outcome.decision, Decision::Allow);

    let second = create_policy_draft(&pool, &policy(&policy_id, "subject.owner")).await?;
    publish_policy_version(&pool, &policy_id, second).await?;
    assert_eq!(
        get_policy_version(&pool, &policy_id, first).await?.state,
        "rolled_back"
    );
    rollback_policy_version(&pool, &policy_id, first).await?;
    assert_eq!(
        get_policy_version(&pool, &policy_id, first).await?.state,
        "published"
    );

    sqlx::query("DELETE FROM abac_policy_versions WHERE policy_id = $1")
        .bind(policy_id)
        .execute(&pool)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K5 Rust acceptance step"]
async fn concurrent_publish_of_one_draft_has_one_success_and_one_rejection() -> Result<()> {
    let pool = test_pool().await;
    let policy_id = format!("k5.concurrent.{}", Uuid::new_v4());
    let version = create_policy_draft(&pool, &policy(&policy_id, "subject.active")).await?;
    let (first, second) = tokio::join!(
        publish_policy_version(&pool, &policy_id, version),
        publish_policy_version(&pool, &policy_id, version),
    );
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    assert_eq!(
        get_policy_version(&pool, &policy_id, version).await?.state,
        "published"
    );
    sqlx::query("DELETE FROM abac_policy_versions WHERE policy_id = $1")
        .bind(policy_id)
        .execute(&pool)
        .await?;
    Ok(())
}
