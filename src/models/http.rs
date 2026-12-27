use reqwest::{Client, ClientBuilder};

#[cfg(feature = "tls-rustls-webpki")]
fn webpki_certs() -> &'static [reqwest::Certificate] {
    use std::sync::OnceLock;

    static CERTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();
    CERTS.get_or_init(|| {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|der| reqwest::Certificate::from_der(der).ok())
            .collect()
    })
}

/// Returns a native `reqwest::ClientBuilder` with the project's HTTP/2 and TLS defaults.
///
/// Keeping the native builder return type makes this chainable anywhere a
/// `reqwest::Client::builder()` would be used.
pub fn client_builder() -> ClientBuilder {
    #[cfg(feature = "tls-rustls-slim")]
    {
        use std::sync::Once;
        static INIT_CRYPTO: Once = Once::new();
        INIT_CRYPTO.call_once(|| {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    let builder = Client::builder().http2_adaptive_window(true);

    #[cfg(feature = "tls-rustls-webpki")]
    let builder = builder.tls_certs_only(webpki_certs().iter().cloned());

    builder
}
