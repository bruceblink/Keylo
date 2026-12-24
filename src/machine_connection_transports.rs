//! Tracks verified native TLS transports until their connection lifetime ends.
//! Registration conveys no authorization. It only allows revocation to close
//! the corresponding socket even when the client sends no further requests.

use super::MachineConnectionRuntimeError;
use crate::machine_connection::{MachineConnectionError, MachineConnectionRegistry};
use std::{collections::HashMap, sync::Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(super) struct MachineTransportRegistry {
    transports: Mutex<HashMap<String, (String, CancellationToken)>>,
}

impl MachineTransportRegistry {
    pub(super) fn register(
        &self,
        id: &str,
        fingerprint: &str,
        registry: &MachineConnectionRegistry,
    ) -> Result<CancellationToken, MachineConnectionRuntimeError> {
        let mut transports = self
            .transports
            .lock()
            .map_err(|_| MachineConnectionRuntimeError::StateUnavailable)?;
        if registry
            .certificate_is_revoked(fingerprint)
            .map_err(MachineConnectionRuntimeError::Connection)?
        {
            return Err(MachineConnectionRuntimeError::Connection(
                MachineConnectionError::CertificateRevoked,
            ));
        }
        let token = CancellationToken::new();
        transports.insert(id.to_owned(), (fingerprint.to_owned(), token.clone()));
        Ok(token)
    }

    pub(super) fn remove(&self, id: &str) {
        if let Ok(mut transports) = self.transports.lock() {
            transports.remove(id);
        }
    }

    pub(super) fn matching(&self, fingerprint: &str) -> Vec<(String, CancellationToken)> {
        self.transports
            .lock()
            .map(|transports| {
                transports
                    .iter()
                    .filter(|(_, (digest, _))| digest == fingerprint)
                    .map(|(id, (_, token))| (id.clone(), token.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}
