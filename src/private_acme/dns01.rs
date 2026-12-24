//! Bounded DNS-01 TXT lookup against one explicitly configured resolver.

use aes_gcm::aead::rand_core::{OsRng, RngCore};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hickory_net::{
    client::{Client, ClientHandle},
    runtime::TokioRuntimeProvider,
    udp::UdpClientStream,
};
use hickory_proto::{
    op::{MessageType, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, time::Duration};
use tokio::task::JoinHandle;

const DNS01_QUERY_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_DNS01_ANSWER_RECORDS: usize = 64;
const MAX_DNS01_RESPONSE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dns01LookupError {
    InvalidResolver,
    InvalidChallengeInput,
    RandomSourceUnavailable,
    ResolverUnavailable,
    InvalidDnsResponse,
}

/// Sends one bounded exact TXT query to the configured resolver address.
#[derive(Debug, Clone, Copy)]
pub struct Dns01Verifier {
    resolver: SocketAddr,
}

impl Dns01Verifier {
    pub fn new(resolver: SocketAddr) -> Result<Self, Dns01LookupError> {
        if resolver.port() == 0
            || resolver.ip().is_unspecified()
            || resolver.ip().is_multicast()
            || matches!(resolver.ip(), std::net::IpAddr::V4(address) if address.is_broadcast())
        {
            return Err(Dns01LookupError::InvalidResolver);
        }
        Ok(Self { resolver })
    }

    pub async fn verify(
        &self,
        dns_name: &str,
        token: &str,
        key_thumbprint: &str,
    ) -> Result<bool, Dns01LookupError> {
        let query_name = validation_name(dns_name)?;
        let expected = expected_txt_value(token, key_thumbprint)?;
        let stream = UdpClientStream::builder(self.resolver, TokioRuntimeProvider::new())
            .with_timeout(Some(DNS01_QUERY_TIMEOUT))
            .with_max_retries(1)
            .build();
        let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(stream);
        let background = BackgroundTask(tokio::spawn(background));
        client.disable_edns();
        let response = tokio::time::timeout(
            DNS01_QUERY_TIMEOUT,
            client.query(query_name.clone(), DNSClass::IN, RecordType::TXT),
        )
        .await
        .map_err(|_| Dns01LookupError::ResolverUnavailable)?
        .map_err(|_| Dns01LookupError::ResolverUnavailable)?;
        drop(background);
        validate_response(&response, &query_name, &expected)
    }
}

pub(crate) fn generate_token() -> Result<String, Dns01LookupError> {
    let mut bytes = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Dns01LookupError::RandomSourceUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn expected_txt_value(token: &str, key_thumbprint: &str) -> Result<String, Dns01LookupError> {
    if !canonical_base64url_32(token) || !canonical_base64url_32(key_thumbprint) {
        return Err(Dns01LookupError::InvalidChallengeInput);
    }
    let key_authorization = format!("{token}.{key_thumbprint}");
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(key_authorization.as_bytes())))
}

fn canonical_base64url_32(value: &str) -> bool {
    if value.len() != 43 || !value.bytes().all(is_base64url_byte) {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .is_ok_and(|decoded| decoded.len() == 32 && URL_SAFE_NO_PAD.encode(decoded) == value)
}

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn validation_name(dns_name: &str) -> Result<Name, Dns01LookupError> {
    if dns_name.is_empty()
        || dns_name.len() > 253
        || dns_name != dns_name.to_ascii_lowercase()
        || dns_name.bytes().any(|byte| {
            !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
        })
    {
        return Err(Dns01LookupError::InvalidChallengeInput);
    }
    Name::from_ascii(format!("_acme-challenge.{dns_name}."))
        .map_err(|_| Dns01LookupError::InvalidChallengeInput)
}

fn validate_response(
    response: &hickory_proto::op::Message,
    query_name: &Name,
    expected: &str,
) -> Result<bool, Dns01LookupError> {
    if response.metadata.message_type != MessageType::Response
        || response.queries.len() != 1
        || response.queries[0].name() != query_name
        || response.queries[0].query_class() != DNSClass::IN
        || response.queries[0].query_type() != RecordType::TXT
        || response.metadata.truncation
        || response.answers.len() > MAX_DNS01_ANSWER_RECORDS
    {
        return Err(Dns01LookupError::InvalidDnsResponse);
    }
    if response.metadata.response_code == ResponseCode::NXDomain {
        return Ok(false);
    }
    if response.metadata.response_code != ResponseCode::NoError {
        return Err(Dns01LookupError::ResolverUnavailable);
    }
    let answer_size = response
        .answers
        .iter()
        .map(|record| record.name.to_ascii().len() + record.data.to_string().len())
        .sum::<usize>();
    if answer_size > MAX_DNS01_RESPONSE_BYTES {
        return Err(Dns01LookupError::InvalidDnsResponse);
    }
    Ok(response.answers.iter().any(|record| {
        &record.name == query_name
            && record.dns_class == DNSClass::IN
            && matches!(&record.data, RData::TXT(txt) if txt_matches(txt, expected.as_bytes()))
    }))
}

fn txt_matches(txt: &hickory_proto::rr::rdata::TXT, expected: &[u8]) -> bool {
    let mut offset = 0_usize;
    for segment in txt.txt_data.iter() {
        let Some(end) = offset.checked_add(segment.len()) else {
            return false;
        };
        if end > expected.len() || expected[offset..end] != **segment {
            return false;
        }
        offset = end;
    }
    offset == expected.len()
}

struct BackgroundTask(JoinHandle<()>);

impl Drop for BackgroundTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::{expected_txt_value, generate_token, validation_name, Dns01LookupError};

    #[test]
    fn token_and_thumbprint_use_canonical_256_bit_base64url() {
        let token = generate_token().expect("system random source should be available");
        assert_eq!(token.len(), 43);
        assert!(token
            .bytes()
            .all(|byte| { byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') }));
        let digest = expected_txt_value(&token, &"A".repeat(43)).unwrap();
        assert_eq!(digest.len(), 43);
        assert!(!digest.contains('='));
    }

    #[test]
    fn validation_name_is_derived_only_from_a_canonical_dns_name() {
        assert_eq!(
            validation_name("api.example.test").unwrap().to_ascii(),
            "_acme-challenge.api.example.test."
        );
        assert_eq!(
            validation_name("../127.0.0.1"),
            Err(Dns01LookupError::InvalidChallengeInput)
        );
    }
}
