//! Optional built-in TLS (`GITGATE_TLS_CERT_FILE`, `GITGATE_TLS_KEY_FILE`), so a simple deployment needs no proxy in
//! front, and clients that only speak HTTPS to a custom host (such as `gh` with `GH_HOST`) can reach gitgate directly.
//!
//! The certificate and key are PEM files. They are read again when either file changes (checked once a minute) and on
//! `SIGHUP`, so a renewed certificate (certbot, cert-manager) is picked up without a restart; a pair that fails to load
//! keeps the previous one in service and is logged.

use anyhow::{Context, Result, anyhow};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::SystemTime,
};
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
struct Pair {
    key: Arc<CertifiedKey>,
    stamp: (Option<SystemTime>, Option<SystemTime>),
}

/// The certificate in service, and the files it came from.
#[derive(Debug)]
pub struct Certs {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<Pair>,
}

fn modified(p: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn load(cert: &PathBuf, key: &PathBuf) -> Result<Arc<CertifiedKey>> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("GITGATE_TLS_CERT_FILE {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("GITGATE_TLS_CERT_FILE {}", cert.display()))?;
    if chain.is_empty() {
        return Err(anyhow!(
            "GITGATE_TLS_CERT_FILE {}: no certificate in it",
            cert.display()
        ));
    }
    let der = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("GITGATE_TLS_KEY_FILE {}", key.display()))?;
    let signing = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(der)
        .map_err(|e| anyhow!("GITGATE_TLS_KEY_FILE {}: {e}", key.display()))?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .map_err(|e| anyhow!("the TLS key does not belong to the certificate: {e}"))?;
    Ok(Arc::new(ck))
}

impl Certs {
    pub fn open(cert: PathBuf, key: PathBuf) -> Result<Arc<Certs>> {
        let pair = Pair {
            key: load(&cert, &key)?,
            stamp: (modified(&cert), modified(&key)),
        };
        Ok(Arc::new(Certs {
            cert,
            key,
            current: RwLock::new(pair),
        }))
    }

    /// Reads the files again; with `only_if_changed`, only when their modification times moved.
    pub fn reload(&self, only_if_changed: bool) {
        let stamp = (modified(&self.cert), modified(&self.key));
        if only_if_changed && self.current.read().unwrap().stamp == stamp {
            return;
        }
        match load(&self.cert, &self.key) {
            Ok(key) => {
                *self.current.write().unwrap() = Pair { key, stamp };
                tracing::info!(cert = %self.cert.display(), "TLS certificate loaded");
            }
            Err(e) => {
                tracing::error!("TLS certificate not reloaded, the previous one stays: {e:#}")
            }
        }
    }

    /// An acceptor for gitgate's listener: TLS 1.2 and 1.3, HTTP/2 and HTTP/1.1 by ALPN.
    pub fn acceptor(self: &Arc<Self>) -> Result<TlsAcceptor> {
        let mut cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(self.clone());
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(cfg)))
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed certificate for 127.0.0.1, or None without openssl.
    pub fn self_signed(dir: &std::path::Path, name: &str) -> Option<(PathBuf, PathBuf)> {
        let (cert, key) = (
            dir.join(format!("{name}.crt")),
            dir.join(format!("{name}.key")),
        );
        let ok = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=gitgate-test",
            ])
            .args(["-addext", "subjectAltName=IP:127.0.0.1"])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .ok()?
            .status
            .success();
        ok.then_some((cert, key))
    }

    #[test]
    fn loads_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let Some((cert, key)) = self_signed(dir.path(), "a") else {
            return;
        };
        let certs = Certs::open(cert.clone(), key.clone()).unwrap();
        let first = certs.current.read().unwrap().key.clone();
        // A broken file keeps the certificate in service.
        std::fs::write(&cert, "not a certificate").unwrap();
        certs.reload(false);
        assert!(Arc::ptr_eq(&first, &certs.current.read().unwrap().key));
        let (c2, k2) = self_signed(dir.path(), "b").unwrap();
        std::fs::copy(c2, &cert).unwrap();
        std::fs::copy(k2, &key).unwrap();
        certs.reload(false);
        assert!(!Arc::ptr_eq(&first, &certs.current.read().unwrap().key));
        // A key that is not the certificate's is refused.
        let (_, k3) = self_signed(dir.path(), "c").unwrap();
        assert!(Certs::open(cert, k3).is_err());
    }
}
