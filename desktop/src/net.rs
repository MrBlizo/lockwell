//! The one way Lockwell makes HTTPS requests (breach check, website icons).

use std::time::Duration;

/// An HTTPS client that trusts the certificates Windows trusts. (ureq's default
/// is its own bundled root list, which with Windows' TLS stack rejects valid
/// sites: "unable to find any user-specified roots in the final cert chain".)
pub fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .https_only(true)
        .max_redirects(4)
        .timeout_global(Some(timeout))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Lockwell")
        .build()
        .into()
}
