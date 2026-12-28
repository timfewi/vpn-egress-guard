use rustls::{ClientConfig, ConfigBuilder, RootCertStore, WantsVerifier};
use std::{net::IpAddr, sync::Arc, time::Duration};

pub fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("AWS-LC supports the enabled TLS versions")
}

pub fn production_config() -> ClientConfig {
    client_builder()
        .with_root_certificates(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth()
}

pub(crate) fn https_client(
    source: IpAddr,
    name: &str,
    target: std::net::SocketAddr,
) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(production_config())
        .tls_sslkeylogfile(false)
        .https_only(true)
        .resolve(name, target)
        .interface(crate::domain::policy::TUNNEL)
        .local_address(source)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2))
        .build()
}
