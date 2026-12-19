//! 安全状态存储键的版本化编码器。
//!
//! 此模块只负责把已由入口验证的命名空间和逻辑键编码为固定摘要。
//! 它不访问 Redis、PostgreSQL 或 `AppState`，也不改变现有运行路径。

use sha2::{Digest, Sha256};

const ENCODING_TAG: &[u8] = b"keylo/security-state-key/v1\0";
const MAX_SEGMENT_BYTES: usize = u32::MAX as usize;

/// 安全状态的独立存储族。
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStateKeyFamily {
    Rate = 1,
    Lock = 2,
    OAuth = 3,
}

/// 编码输入中的字段名称，用于报告拒绝原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStateKeyPart {
    Namespace,
    LogicalKey,
}

/// 安全状态键编码失败的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityStateKeyError {
    /// 字节输入不是完整的 UTF-8 字符串。
    InvalidUtf8 { part: SecurityStateKeyPart },
    /// 字段不能用四字节无符号长度表示。
    SegmentTooLong {
        part: SecurityStateKeyPart,
        length: usize,
    },
    /// OAuth state 不是 canonical lowercase UUID v4。
    InvalidOAuthState,
}

/// 计算一个安全状态键的 32 字节 SHA-256 摘要。
///
/// `namespace` 和 `logical_key` 可以为空。入口层必须在调用前完成业务
/// 标识符、请求体和权限校验；本函数只执行固定字节编码和长度边界检查。
pub fn encode(
    family: SecurityStateKeyFamily,
    namespace: &str,
    logical_key: &str,
) -> Result<[u8; 32], SecurityStateKeyError> {
    encode_bytes(family, namespace.as_bytes(), logical_key.as_bytes())
}

/// 以原始字节接收编码输入，并在摘要计算前验证 UTF-8。
///
/// `&str` 入口已经保证 UTF-8；保留此字节入口是为了让文件、协议或迁移
/// 适配器不能把替换字符或未经验证的原始字节写入安全状态命名空间。
pub fn encode_bytes(
    family: SecurityStateKeyFamily,
    namespace: &[u8],
    logical_key: &[u8],
) -> Result<[u8; 32], SecurityStateKeyError> {
    validate_segment(namespace, SecurityStateKeyPart::Namespace)?;
    validate_segment(logical_key, SecurityStateKeyPart::LogicalKey)?;

    let mut hasher = Sha256::new();
    hasher.update(ENCODING_TAG);
    hasher.update([family as u8]);
    write_segment(&mut hasher, namespace);
    write_segment(&mut hasher, logical_key);
    Ok(hasher.finalize().into())
}

/// 编码 rate 状态键。
pub fn rate_digest(namespace: &str, logical_key: &str) -> Result<[u8; 32], SecurityStateKeyError> {
    encode(SecurityStateKeyFamily::Rate, namespace, logical_key)
}

/// 编码 lock 状态键。
pub fn lock_digest(namespace: &str, logical_key: &str) -> Result<[u8; 32], SecurityStateKeyError> {
    encode(SecurityStateKeyFamily::Lock, namespace, logical_key)
}

/// 校验并编码 OAuth 状态键。
///
/// OAuth state 必须先通过现有 canonical lowercase UUID v4 校验。校验失败
/// 时不计算摘要，避免非法回调建立可消费的安全状态记录。
pub fn oauth_digest(namespace: &str, state: &str) -> Result<[u8; 32], SecurityStateKeyError> {
    if crate::models::canonical_oauth_state(state).is_none() {
        return Err(SecurityStateKeyError::InvalidOAuthState);
    }
    encode(SecurityStateKeyFamily::OAuth, namespace, state)
}

fn validate_segment(value: &[u8], part: SecurityStateKeyPart) -> Result<(), SecurityStateKeyError> {
    if value.len() > MAX_SEGMENT_BYTES {
        return Err(SecurityStateKeyError::SegmentTooLong {
            part,
            length: value.len(),
        });
    }
    std::str::from_utf8(value)
        .map(|_| ())
        .map_err(|_| SecurityStateKeyError::InvalidUtf8 { part })
}

fn write_segment(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u32).to_be_bytes());
    hasher.update(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_segments_remain_distinct_and_encodable() {
        let namespace_empty = encode(SecurityStateKeyFamily::Rate, "", "key").unwrap();
        let key_empty = encode(SecurityStateKeyFamily::Rate, "namespace", "").unwrap();
        assert_ne!(namespace_empty, key_empty);
    }

    #[test]
    fn raw_non_utf8_input_is_rejected_before_hashing() {
        let error = encode_bytes(SecurityStateKeyFamily::Lock, b"keylo", &[0xff]).unwrap_err();
        assert_eq!(
            error,
            SecurityStateKeyError::InvalidUtf8 {
                part: SecurityStateKeyPart::LogicalKey
            }
        );
    }

    #[test]
    fn oauth_digest_rejects_noncanonical_state() {
        assert_eq!(
            oauth_digest("keylo", "00000000-0000-1000-8000-000000000001"),
            Err(SecurityStateKeyError::InvalidOAuthState)
        );
        assert_eq!(
            oauth_digest("keylo", "00000000-0000-4000-8000-00000000000A"),
            Err(SecurityStateKeyError::InvalidOAuthState)
        );
    }
}
