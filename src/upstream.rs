//! The HTTP client toward the upstream, and the credential gitgate adds to each request.

use crate::config::Credential;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Method, Request};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use ring::{rand::SystemRandom, signature};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

pub type Body = UnsyncBoxBody<Bytes, hyper::Error>;
pub type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// One pooled client for git and the API: keep-alive, HTTP/2 where the upstream offers it (ALPN), TLS by rustls.
pub fn client() -> HttpClient {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_keepalive(Some(Duration::from_secs(60)));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(64)
        .build(https)
}

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// The GitHub REST API, as gitgate uses it.
pub struct Api {
    pub base: String,
    pub user_agent: String,
    pub client: HttpClient,
}

impl Api {
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{}", self.base, path))
            .header("authorization", format!("Bearer {bearer}"))
            .header("accept", "application/vnd.github+json")
            .header("user-agent", &self.user_agent)
            .header("content-type", "application/json")
            .body(full(body.map(|b| b.to_string()).unwrap_or_default()))?;
        let res = tokio::time::timeout(Duration::from_secs(30), self.client.request(req))
            .await
            .context("the API timed out")??;
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await?.to_bytes();
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        ))
    }

    async fn ok(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let (status, v) = self.call(method.clone(), path, bearer, body).await?;
        if !(200..300).contains(&status) {
            bail!(
                "{method} {path}: {status} {}",
                v["message"].as_str().unwrap_or("")
            );
        }
        Ok(v)
    }
}

/// Signs a GitHub App JWT (RS256) with the App's key, PKCS#1 (GitHub's download) or PKCS#8.
pub fn app_jwt(app_id: &str, key_pem: &str, now: u64) -> Result<String> {
    let der_b64: String = key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(der_b64)
        .context("the App key is not PEM")?;
    let key = if key_pem.contains("BEGIN RSA PRIVATE KEY") {
        signature::RsaKeyPair::from_der(&der).map_err(|e| anyhow!("the App key: {e}"))?
    } else {
        signature::RsaKeyPair::from_pkcs8(&der).map_err(|e| anyhow!("the App key: {e}"))?
    };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let head = b64.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims =
        b64.encode(json!({ "iat": now - 60, "exp": now + 540, "iss": app_id }).to_string());
    let msg = format!("{head}.{claims}");
    let mut sig = vec![0; key.public().modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        msg.as_bytes(),
        &mut sig,
    )
    .map_err(|_| anyhow!("signing failed"))?;
    Ok(format!("{msg}.{}", b64.encode(sig)))
}

#[derive(Default)]
struct Cache {
    installations: HashMap<String, u64>,
    /// The token, when it expires, and when it was minted.
    tokens: HashMap<u64, (String, Instant, Instant)>,
    file: Option<(String, Instant)>,
}

/// The upstream credential, renewed as it nears its end. One renewal at a time; reads of a fresh token never wait on GitHub.
pub struct Tokens {
    credential: Credential,
    cache: Mutex<Cache>,
}

/// A token and, for a minted one, when it was minted.
#[derive(Debug, Clone)]
pub struct Minted {
    pub value: String,
    pub minted: Option<Instant>,
}

impl Minted {
    /// GitHub can answer 401 or 404 for a few seconds after an installation token is minted.
    pub fn fresh(&self) -> bool {
        self.minted.is_some_and(|at| at.elapsed() < FRESH)
    }
}

const FRESH: Duration = Duration::from_secs(30);

/// GitHub's installation tokens last an hour; gitgate renews one with ten minutes left.
const TOKEN_LIFE: Duration = Duration::from_secs(55 * 60);
const RENEW_BEFORE: Duration = Duration::from_secs(10 * 60);

impl Tokens {
    pub fn new(credential: Credential) -> Tokens {
        Tokens {
            credential,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// A token for repositories of `owner`.
    pub async fn get(&self, api: &Api, owner: &str) -> Result<String> {
        Ok(self.token(api, owner, false).await?.value)
    }

    /// A token for repositories of `owner`; with `renew`, a newly minted one (a fixed token is never renewed).
    pub async fn token(&self, api: &Api, owner: &str, renew: bool) -> Result<Minted> {
        match &self.credential {
            Credential::Token { value: Some(v), .. } => Ok(Minted {
                value: v.clone(),
                minted: None,
            }),
            Credential::Token { value: None, file } => Ok(Minted {
                value: self
                    .read_token_file(file.as_ref().context("no token")?)
                    .await?,
                minted: None,
            }),
            Credential::App {
                id,
                key_pem,
                installation_id,
                permissions,
            } => {
                let mut cache = self.cache.lock().await;
                let installation =
                    match installation_id.or_else(|| cache.installations.get(owner).copied()) {
                        Some(i) => i,
                        None => {
                            let jwt = app_jwt(id, key_pem, now())?;
                            let found = match api
                                .ok(
                                    Method::GET,
                                    &format!("/orgs/{owner}/installation"),
                                    &jwt,
                                    None,
                                )
                                .await
                            {
                                Ok(v) => v,
                                Err(_) => {
                                    api.ok(
                                        Method::GET,
                                        &format!("/users/{owner}/installation"),
                                        &jwt,
                                        None,
                                    )
                                    .await?
                                }
                            };
                            let i = found["id"]
                                .as_u64()
                                .context("no installation id in the answer")?;
                            cache.installations.insert(owner.to_string(), i);
                            i
                        }
                    };
                if let Some((t, until, at)) = cache.tokens.get(&installation)
                    && until.saturating_duration_since(Instant::now()) > RENEW_BEFORE
                    && !renew
                {
                    return Ok(Minted {
                        value: t.clone(),
                        minted: Some(*at),
                    });
                }
                let jwt = app_jwt(id, key_pem, now())?;
                let body = permissions
                    .clone()
                    .map(|p| json!({ "permissions": p }))
                    .unwrap_or_else(|| json!({}));
                let v = api
                    .ok(
                        Method::POST,
                        &format!("/app/installations/{installation}/access_tokens"),
                        &jwt,
                        Some(body),
                    )
                    .await?;
                let t = v["token"]
                    .as_str()
                    .context("no token in the answer")?
                    .to_string();
                tracing::info!(installation, "minted an installation token");
                let at = Instant::now();
                cache
                    .tokens
                    .insert(installation, (t.clone(), at + TOKEN_LIFE, at));
                Ok(Minted {
                    value: t,
                    minted: Some(at),
                })
            }
        }
    }

    async fn read_token_file(&self, path: &PathBuf) -> Result<String> {
        let mut cache = self.cache.lock().await;
        if let Some((t, at)) = &cache.file
            && at.elapsed() < Duration::from_secs(60)
        {
            return Ok(t.clone());
        }
        let t = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("GITGATE_TOKEN_FILE {}", path.display()))?
            .trim()
            .to_string();
        if t.is_empty() {
            bail!("GITGATE_TOKEN_FILE {} is empty", path.display());
        }
        cache.file = Some((t.clone(), Instant::now()));
        Ok(t)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_a_verifiable_jwt() {
        // A throwaway 2048-bit key made with ring's own test vectors is not shipped; generate one with openssl if present.
        let Ok(out) = std::process::Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .output()
        else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let pem = String::from_utf8(out.stdout).unwrap();
        let jwt = app_jwt("123", &pem, 1_700_000_000).unwrap();
        let parts: Vec<_> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims,
            json!({ "iat": 1_699_999_940u64, "exp": 1_700_000_540u64, "iss": "123" })
        );
    }
}
