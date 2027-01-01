//! 本人邮箱功能的公开链接和邮件服务配置。

use super::Config;

impl Config {
    /// Recovery links require an explicit public HTTPS origin and mail provider.
    /// Loopback HTTP is allowed only for explicitly opted-in development and tests.
    pub fn account_email_available(&self) -> bool {
        self.account_email_enabled
            && (self.mail_provider == "smtp"
                || (self.mail_provider == "resend" && self.resend_configuration_valid()))
            && self.oidc_public_issuer.as_deref().is_some_and(|issuer| {
                url::Url::parse(issuer).is_ok_and(|url| {
                    url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && (url.scheme() == "https" || self.account_email_loopback_http(&url))
                })
            })
    }

    pub(super) fn account_email_loopback_http(&self, url: &url::Url) -> bool {
        self.allow_insecure_internal_http
            && matches!(self.environment.as_str(), "development" | "test")
            && url.scheme() == "http"
            && url.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn account_email_requires_https_except_opted_in_loopback_tests() {
        let mut config = Config {
            account_email_enabled: true,
            mail_provider: "smtp".into(),
            smtp_host: Some("smtp.example.test".into()),
            smtp_from: Some("Keylo <no-reply@example.test>".into()),
            allow_insecure_internal_http: true,
            environment: "production".into(),
            oidc_public_issuer: Some("http://127.0.0.1:2345".into()),
            ..Config::default()
        };
        assert!(!config.account_email_available());
        config.environment = "test".into();
        assert!(config.account_email_available());
        config.account_email_enabled = false;
        assert!(!config.account_email_available());
        config.account_email_enabled = true;
        config.mail_provider = "disabled".into();
        assert!(!config.account_email_available());
        config.mail_provider = "smtp".into();
        config.oidc_public_issuer = Some("http://example.test".into());
        assert!(!config.account_email_available());
        config.oidc_public_issuer = Some("https://example.test".into());
        assert!(config.account_email_available());
    }

    #[test]
    fn default_account_email_does_not_enable_unconfigured_delivery() {
        let mut config = Config::default();
        assert!(config.account_email_enabled);
        assert!(!config.account_email_available());
        let mut errors = Vec::new();
        config.validate_mail_provider(&mut errors);
        assert!(errors.is_empty());
        config.mail_provider = "smtp".into();
        config.smtp_host = Some("smtp.example.test".into());
        config.smtp_from = Some("Keylo <no-reply@example.test>".into());
        config.oidc_public_issuer = None;
        config.validate_mail_provider(&mut errors);
        assert!(errors.is_empty());
        assert!(!config.account_email_available());
    }
}
