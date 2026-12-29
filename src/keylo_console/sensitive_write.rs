//! Shared transaction boundaries for platform operations requiring personal TOTP.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessAccess, BusinessEvent, BusinessScope},
    operations::{self, Claim, OperationContext, StoredResponse},
};
use anyhow::Result;
use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::json;
use sqlx::PgPool;
use std::{fmt, marker::PhantomData};

/// Require a JSON object while preserving duplicate keys for the input type to reject.
pub(super) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// Recheck current permissions and require an enrolled factor even on replay.
pub(super) async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    permission: &str,
) -> Result<Result<BusinessAccess<'a>, Decision>> {
    let access = match business_write::authorize(pool, token, BusinessScope::Platform, permission)
        .await?
    {
        Ok(access) => access,
        Err(business_write::BusinessAccessError::Unauthenticated) => {
            return Ok(Err(Decision::Unauthenticated))
        }
        Err(business_write::BusinessAccessError::NotFound) => return Ok(Err(Decision::NotFound)),
        Err(business_write::BusinessAccessError::Forbidden) => return Ok(Err(Decision::Forbidden)),
    };
    if !access.totp_enabled {
        return Ok(Err(Decision::Forbidden));
    }
    Ok(Ok(access))
}

/// Reserve the operation before locking the resource. A replay needs no new proof.
pub(super) async fn claim(
    access: &mut BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
) -> Result<Option<Decision>> {
    Ok(match operations::claim(&mut access.tx, ctx).await? {
        Claim::New => None,
        Claim::Replay(response) => Some(Decision::Response(response)),
        Claim::Conflict => Some(Decision::Conflict),
        Claim::Processing => Some(Decision::Processing),
        Claim::Expired => Some(Decision::Expired),
    })
}

/// Persist a business conflict without including request content.
pub(super) async fn failure(
    access: &mut BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    event: &BusinessEvent<'_>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        etag: None,
        body: json!({"code":code,"message":message,"request_id":event.request_id}),
    };
    business_write::finish(&mut access.tx, ctx, event, &response).await?;
    Ok(Decision::Response(response))
}

/// Commit only a stored result. All other decisions release locks and claims.
pub(super) async fn close(access: BusinessAccess<'_>, decision: Decision) -> Result<Decision> {
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}
