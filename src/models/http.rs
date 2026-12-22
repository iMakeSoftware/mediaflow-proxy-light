use reqwest::{Client, ClientBuilder};

#[cfg(any(feature = "tls-rustls-webpki", feature = "tls-rustls-full"))]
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

/// Returns a `ClientBuilder` configured with bundled Mozilla roots when
/// `tls-rustls-webpki` or 'tls-rustls-full' is active, or the default platform verifier if only 'tls-rustls' is active.
pub fn client_builder() -> ClientBuilder {
    #[cfg(feature = "tls-rustls")]
    {
        use std::sync::Once;
        static INIT_CRYPTO: Once = Once::new();
        INIT_CRYPTO.call_once(|| {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    let builder = Client::builder();

    #[cfg(any(feature = "tls-rustls-webpki", feature = "tls-rustls-full"))]
    let builder = builder.tls_certs_only(webpki_certs().iter().cloned());

    builder
}
