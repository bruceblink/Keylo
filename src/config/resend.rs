//! Resend HTTPS 配置校验。错误仅包含变量名。
use super::Config;
use lettre::message::Mailbox;

impl Config {
    fn valid_resend_key(&self) -> bool {
        self.resend_api_key
            .as_deref()
            .is_some_and(|key| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_graphic()))
    }

    fn valid_resend_from(&self) -> bool {
        self.resend_from.as_deref().is_some_and(|from| {
            !from.chars().any(char::is_control) && from.parse::<Mailbox>().is_ok()
        })
    }

    /// 返回已验证的投递端点。仅显式允许的开发或测试环境可使用回环 HTTP。
    pub fn resend_api_endpoint(&self) -> Option<url::Url> {
        let raw = &self.resend_api_url;
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let url = url::Url::parse(raw).ok()?;
        let authority = raw.split_once("://")?.1.split('/').next()?;
        if url.host_str().is_none()
            || authority.contains('@')
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !(url.scheme() == "https" || self.account_email_loopback_http(&url))
        {
            return None;
        }
        Some(url)
    }

    pub(super) fn resend_configuration_valid(&self) -> bool {
        self.valid_resend_key() && self.valid_resend_from() && self.resend_api_endpoint().is_some()
    }

    pub(super) fn validate_resend_provider(&self, errors: &mut Vec<String>) {
        if !self.valid_resend_key() {
            errors.push("RESEND_API_KEY must contain only non-whitespace ASCII characters".into());
        }
        if !self.valid_resend_from() {
            errors.push("RESEND_FROM must be a valid sender mailbox".into());
        }
        if self.resend_api_endpoint().is_none() {
            errors.push(
                "RESEND_API_URL must be an HTTPS endpoint without credentials, query or fragment"
                    .into(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn resend_requires_a_valid_key_and_sender_without_disclosing_values() {
        let mut config = Config {
            mail_provider: "resend".into(),
            account_email_enabled: true,
            oidc_public_issuer: Some("https://keylo.example.test".into()),
            ..Config::default()
        };
        let mut errors = Vec::new();
        config.validate_mail_provider(&mut errors);
        assert!(errors.iter().any(|error| error.contains("RESEND_API_KEY")));
        assert!(errors.iter().any(|error| error.contains("RESEND_FROM")));
        assert!(!config.account_email_available());

        config.resend_api_key = Some("synthetic-key".into());
        config.resend_from = Some("Keylo <no-reply@example.test>".into());
        errors.clear();
        config.validate_mail_provider(&mut errors);
        assert!(errors.is_empty());
        assert!(config.account_email_available());
        assert!(!format!("{config:?}").contains("synthetic-key"));

        config.resend_api_key = Some("synthetic key".into());
        config.resend_from = Some("invalid\nmailbox".into());
        config.validate_mail_provider(&mut errors);
        assert!(!config.account_email_available());
        assert!(!errors.join(" ").contains("synthetic key"));
    }

    #[test]
    fn resend_endpoint_requires_a_safe_origin_and_allows_explicit_test_loopback() {
        let mut config = Config {
            environment: "production".into(),
            allow_insecure_internal_http: true,
            ..Config::default()
        };
        assert_eq!(
            config.resend_api_endpoint().unwrap().as_str(),
            "https://api.resend.com/emails"
        );
        for endpoint in [
            "http://127.0.0.1:1234/emails",
            "https://user@example.test/emails",
            "https://example.test/emails?key=value",
            "https://example.test/emails#fragment",
            "https://example.test/invalid path",
            "file:///emails",
        ] {
            config.resend_api_url = endpoint.into();
            assert!(config.resend_api_endpoint().is_none());
        }
        config.environment = "test".into();
        config.resend_api_url = "http://127.0.0.1:1234/emails".into();
        assert!(config.resend_api_endpoint().is_some());
        config.resend_api_url = "http://example.test/emails".into();
        assert!(config.resend_api_endpoint().is_none());
        config.resend_api_url = "http://localhost:1234/emails".into();
        config.allow_insecure_internal_http = false;
        assert!(config.resend_api_endpoint().is_none());
    }
}
