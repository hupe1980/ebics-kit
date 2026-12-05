//! The bundled HTTPS transport (feature `ureq`): ureq over rustls with the aws-lc-rs
//! provider, certificates checked by the platform verifier.

use std::sync::Arc;
use std::time::Duration;

use crate::client::{Response, Transport, TransportError};
use crate::error::Error;

/// HTTPS over ureq. Redirects are not followed; plain `http` is refused.
#[derive(Debug, Clone)]
pub struct Ureq {
    agent: ureq::Agent,
    max_body: u64,
}

impl Ureq {
    /// A transport that reads at most `max_body` bytes per response, with 30 s to connect
    /// and 120 s per request.
    ///
    /// # Errors
    /// [`ErrorKind::Transport`](crate::ErrorKind::Transport) if TLS cannot be set up.
    pub fn new(max_body: usize) -> Result<Self, Error> {
        Self::with_timeouts(max_body, Duration::from_secs(30), Duration::from_secs(120))
    }

    /// As [`new`](Self::new), with other timeouts.
    ///
    /// # Errors
    /// [`ErrorKind::Transport`](crate::ErrorKind::Transport) if TLS cannot be set up.
    pub fn with_timeouts(max_body: usize, connect: Duration, request: Duration) -> Result<Self, Error> {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(connect))
            .timeout_global(Some(request))
            .user_agent(crate::message::PRODUCT)
            .build()
            .into();
        Ok(Self { agent, max_body: max_body as u64 })
    }
}

impl Transport for Ureq {
    fn post(&mut self, url: &str, body: Vec<u8>) -> Result<Response, TransportError> {
        let mut r = self
            .agent
            .post(url)
            .header("Content-Type", "text/xml; charset=UTF-8")
            .send(&body[..])
            .map_err(|e| TransportError::with_source("request failed", e))?;
        let status = r.status().as_u16();
        let content_type = r.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = r
            .body_mut()
            .with_config()
            .limit(self.max_body)
            .read_to_vec()
            .map_err(|e| TransportError::with_source("reading the response failed", e))?;
        Ok(Response { status, content_type, body })
    }
}
