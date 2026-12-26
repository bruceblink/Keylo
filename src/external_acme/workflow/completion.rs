//! Verify an issued order before publishing or deciding whether to renew it.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Result};

use super::{cleanup_challenges, store, verify, Config, Finish, OrderFile, Phase};

/// Recover only a previously saved finalization. A newly received certificate
/// inside the renewal window is rejected until the configuration is corrected.
pub(super) fn accept_certificate(
    config: &Config,
    request: &verify::Request,
    state: &mut OrderFile,
    pem: &str,
    recovering: bool,
) -> Result<Finish> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    let expiry = if recovering {
        let (expiry, valid_from) = verify::recovered_chain(config, request, pem, now)?;
        // Legacy states may lack both timestamps. The verified leaf's
        // validity start is the available lower bound in that case.
        let started = state
            .finalizing_at
            .or(state.issued_at)
            .unwrap_or(valid_from);
        ensure!(
            started > 0 && started <= now,
            "invalid ACME finalization time"
        );
        ensure!(
            expiry.saturating_sub(started) > config.renew_before_seconds as i64,
            "renewal window must be shorter than the issued certificate lifetime"
        );
        if expiry <= now.saturating_add(config.renew_before_seconds as i64) {
            // The verified old chain is never written to the public output.
            return Ok(Finish::Renew);
        }
        expiry
    } else if state.phase == Phase::Finalizing {
        // Verify even an expired result before recording the rejected order.
        verify::recovered_chain(config, request, pem, now)?.0
    } else {
        verify::chain(config, request, pem)?
    };
    if state.phase == Phase::Complete {
        ensure!(
            state.not_after == Some(expiry),
            "completed ACME order expiry changed"
        );
    } else {
        if expiry.saturating_sub(now) <= config.renew_before_seconds as i64 {
            if state.phase == Phase::Finalizing {
                state.phase = Phase::Rejected;
                store::save_state(&config.state_dir, state)?;
            }
            anyhow::bail!("renewal window must be shorter than the issued certificate lifetime");
        }
        state.issued_at = Some(now);
        state.not_after = Some(expiry);
    }
    let public_pem = verify::public_pem(pem)?;
    store::write_atomic(&config.chain_pem, public_pem.as_bytes(), 0o644)?;
    state.phase = Phase::Complete;
    store::save_state(&config.state_dir, state)?;
    cleanup_challenges(config, state)?;
    println!("external ACME certificate chain verified and written");
    Ok(Finish::Complete)
}
