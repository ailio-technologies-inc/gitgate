//! The HTTP client toward the upstream, and the credential gitgate adds to each request.

use crate::config::{AppScope, Credential, Mode};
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
    sync::Arc,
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
    /// Where GitHub's `X-RateLimit-Remaining` answers are recorded, when set.
    pub metrics: Option<std::sync::Arc<crate::metrics::Metrics>>,
}

/// Records GitHub's remaining rate limit from a response's headers (`X-RateLimit-Remaining`, `X-RateLimit-Resource`).
pub fn note_rate_limit(metrics: &crate::metrics::Metrics, headers: &hyper::HeaderMap) {
    let get = |h: &str| headers.get(h).and_then(|v| v.to_str().ok());
    let Some(left) = get("x-ratelimit-remaining").and_then(|v| v.parse::<i64>().ok()) else {
        return;
    };
    let resource = get("x-ratelimit-resource")
        .filter(|r| r.len() <= 32 && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .unwrap_or("core");
    metrics.set(
        "gitgate_github_rate_limit_remaining",
        &[("resource", resource)],
        left,
    );
}

impl Api {
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        self.call_url(method, &format!("{}{}", self.base, path), bearer, body)
            .await
    }

    /// The same, at a full URL (the GraphQL endpoint is not under the REST base on GitHub Enterprise Server).
    pub async fn call_url(
        &self,
        method: Method,
        url: &str,
        bearer: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value)> {
        let req = Request::builder()
            .method(method)
            .uri(url)
            .header("authorization", format!("Bearer {bearer}"))
            .header("accept", "application/vnd.github+json")
            .header("user-agent", &self.user_agent)
            .header("content-type", "application/json")
            .body(full(body.map(|b| b.to_string()).unwrap_or_default()))?;
        let res = tokio::time::timeout(Duration::from_secs(30), self.client.request(req))
            .await
            .context("the API timed out")??;
        let status = res.status().as_u16();
        if let Some(m) = &self.metrics {
            note_rate_limit(m, res.headers());
        }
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

/// What a token is for. GitHub is asked for that much and no more, so it enforces least privilege itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// upload-pack (clone, fetch), in either mode.
    Fetch,
    /// receive-pack (the advertisement and the push itself), in the request's mode.
    Push(Mode),
    /// Any other permission set, e.g. `{"pull_requests":"write","contents":"read","metadata":"read"}` for an API call.
    Custom(Value),
}

impl Purpose {
    /// The permissions to ask for; None asks for everything the installation has. Only an App's tokens can be narrowed.
    pub fn permissions<'a>(&'a self, credential: &'a Credential) -> Option<&'a Value> {
        let Credential::App {
            fetch,
            unmanaged,
            managed,
            ..
        } = credential
        else {
            return None;
        };
        match self {
            Purpose::Fetch => Some(fetch),
            Purpose::Push(Mode::Unmanaged) => Some(unmanaged),
            Purpose::Push(Mode::Managed) => managed.as_ref(),
            Purpose::Custom(p) => Some(p),
        }
    }
}

/// The token a request wants.
#[derive(Debug, Clone)]
pub struct Want<'a> {
    pub owner: &'a str,
    /// The repository, without its owner; None for a token good for the whole installation.
    pub repo: Option<&'a str>,
    pub purpose: Purpose,
}

/// The App could not mint a token for this repository: it does not exist, or the App is not installed on it.
#[derive(Debug)]
pub struct Unreachable(pub String);

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the App cannot reach {}", self.0)
    }
}

impl std::error::Error for Unreachable {}

/// One cached token is for one installation, repository (lower case; None: all of them) and permission set (as JSON).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    installation: u64,
    repo: Option<String>,
    permissions: String,
}

/// A minted token, when it is to be renewed by, and when it was minted.
struct Entry {
    value: String,
    until: Instant,
    minted: Instant,
}

/// The token of one key. Its lock is held while that key mints, so concurrent requests for it mint once, and no other key
/// waits.
type Slot = Arc<Mutex<Option<Entry>>>;

/// The upstream credential, renewed as it nears its end. Reads of a fresh token never wait on GitHub; a mint waits only for
/// a mint of the same key.
pub struct Tokens {
    credential: Credential,
    /// Owner -> installation id. Looked up without holding the lock, so a slow lookup holds up no other owner.
    installations: std::sync::Mutex<HashMap<String, u64>>,
    /// Never held across an await: it only hands out slots.
    tokens: std::sync::Mutex<HashMap<Key, Slot>>,
    file: Mutex<Option<(String, Instant)>>,
    /// Installation tokens minted, and mints that failed.
    pub mints: std::sync::atomic::AtomicU64,
    pub mint_failures: std::sync::atomic::AtomicU64,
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

/// At most this many tokens are kept (one per repository and purpose in use within the hour).
const MAX_TOKENS: usize = 2000;

impl Tokens {
    pub fn new(credential: Credential) -> Tokens {
        Tokens {
            credential,
            installations: Default::default(),
            tokens: Default::default(),
            file: Mutex::new(None),
            mints: Default::default(),
            mint_failures: Default::default(),
        }
    }

    /// A fetch token for repositories of `owner`, good for the whole installation (for `/readyz`).
    pub async fn get(&self, api: &Api, owner: &str) -> Result<String> {
        let want = Want {
            owner,
            repo: None,
            purpose: Purpose::Fetch,
        };
        Ok(self.token(api, &want, false).await?.value)
    }

    /// The token `want` asks for; with `renew`, a newly minted one (a fixed token is never renewed).
    pub async fn token(&self, api: &Api, want: &Want<'_>, renew: bool) -> Result<Minted> {
        let (id, key_pem, installation_id, scope) = match &self.credential {
            Credential::Token { value: Some(v), .. } => {
                return Ok(Minted {
                    value: v.clone(),
                    minted: None,
                });
            }
            Credential::Token { value: None, file } => {
                return Ok(Minted {
                    value: self
                        .read_token_file(file.as_ref().context("no token")?)
                        .await?,
                    minted: None,
                });
            }
            Credential::App {
                id,
                key_pem,
                installation_id,
                scope,
                ..
            } => (id, key_pem, installation_id, scope),
        };
        let installation = match installation_id {
            Some(i) => *i,
            None => self.installation(api, id, key_pem, want.owner).await?,
        };
        let repo = match scope {
            AppScope::Repository => want.repo,
            AppScope::Installation => None,
        };
        let permissions = want.purpose.permissions(&self.credential);
        let slot = self.slot(Key {
            installation,
            repo: repo.map(str::to_ascii_lowercase),
            permissions: permissions.map(Value::to_string).unwrap_or_default(),
        });
        let mut entry = slot.lock().await;
        if let Some(e) = &*entry
            && e.until.saturating_duration_since(Instant::now()) > RENEW_BEFORE
            && !renew
        {
            return Ok(Minted {
                value: e.value.clone(),
                minted: Some(e.minted),
            });
        }
        // `repositories` takes names without the owner; no `permissions` asks for everything the installation has.
        let mut body = json!({});
        if let Some(r) = repo {
            body["repositories"] = json!([r]);
        }
        if let Some(p) = permissions {
            body["permissions"] = p.clone();
        }
        let jwt = app_jwt(id, key_pem, now())?;
        let path = format!("/app/installations/{installation}/access_tokens");
        let (status, v) = api
            .call(Method::POST, &path, &jwt, Some(body))
            .await
            .inspect_err(|_| {
                self.mint_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            })?;
        if !(200..300).contains(&status) {
            self.mint_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // GitHub answers 422 for a repository that does not exist or the installation does not cover (a 404 is the
        // installation itself: an operator's problem, not the caller's).
        if let Some(r) = repo
            && status == 422
        {
            return Err(Unreachable(format!("{}/{r}", want.owner)).into());
        }
        if !(200..300).contains(&status) {
            bail!(
                "POST {path}: {status} {}",
                v["message"].as_str().unwrap_or("")
            );
        }
        let t = v["token"]
            .as_str()
            .context("no token in the answer")?
            .to_string();
        tracing::info!(installation, repo, purpose = ?want.purpose, "minted an installation token");
        self.mints
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let at = Instant::now();
        *entry = Some(Entry {
            value: t.clone(),
            until: at + TOKEN_LIFE,
            minted: at,
        });
        Ok(Minted {
            value: t,
            minted: Some(at),
        })
    }

    /// The installation of `owner`: the org's, else the user's.
    async fn installation(&self, api: &Api, id: &str, key_pem: &str, owner: &str) -> Result<u64> {
        let known = self.installations.lock().unwrap().get(owner).copied();
        if let Some(i) = known {
            return Ok(i);
        }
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
        self.installations
            .lock()
            .unwrap()
            .insert(owner.to_string(), i);
        Ok(i)
    }

    /// The slot of `key`, made if new. When full, the expired (or never minted) go first, then the soonest to expire; a
    /// slot minting right now is locked, so kept.
    fn slot(&self, key: Key) -> Slot {
        let mut tokens = self.tokens.lock().unwrap();
        if !tokens.contains_key(&key) && tokens.len() >= MAX_TOKENS {
            let now = Instant::now();
            tokens.retain(|_, s| match s.try_lock() {
                Ok(e) => e.as_ref().is_some_and(|e| e.until > now),
                Err(_) => true,
            });
            if tokens.len() >= MAX_TOKENS {
                let soonest = tokens
                    .iter()
                    .filter_map(|(k, s)| Some((s.try_lock().ok()?.as_ref()?.until, k.clone())))
                    .min_by_key(|(until, _)| *until);
                if let Some((_, k)) = soonest {
                    tokens.remove(&k);
                }
            }
        }
        tokens.entry(key).or_default().clone()
    }

    async fn read_token_file(&self, path: &PathBuf) -> Result<String> {
        let mut cache = self.file.lock().await;
        if let Some((t, at)) = &*cache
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
        *cache = Some((t.clone(), Instant::now()));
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

    /// A throwaway 2048-bit key from openssl, or None when openssl is missing (no key is shipped).
    fn key() -> Option<String> {
        let out = std::process::Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap())
    }

    #[test]
    fn signs_a_verifiable_jwt() {
        let Some(pem) = key() else { return };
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

    /// A stand-in for GitHub's App API: every mint's body is recorded, and a fetch token's mint for the repository `slow`
    /// waits for a permit on `gate`. A repository named `missing` is not one the App can reach.
    struct Stand {
        mints: std::sync::Mutex<Vec<Value>>,
        lookups: std::sync::atomic::AtomicUsize,
        gate: tokio::sync::Semaphore,
    }

    impl Stand {
        fn mints_for(&self, repo: &str) -> Vec<Value> {
            let mints = self.mints.lock().unwrap();
            mints
                .iter()
                .filter(|b| b["repositories"] == json!([repo]))
                .cloned()
                .collect()
        }
    }

    async fn stand_in() -> (Api, Arc<Stand>) {
        let stand = Arc::new(Stand {
            mints: Default::default(),
            lookups: Default::default(),
            gate: tokio::sync::Semaphore::new(0),
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let s = stand.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = l.accept().await.unwrap();
                let s = s.clone();
                let answer = move |req: Request<hyper::body::Incoming>| {
                    let s = s.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let (status, body) = if path == "/orgs/acme/installation" {
                            s.lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            (200, json!({ "id": 7 }))
                        } else if path == "/app/installations/7/access_tokens" {
                            let bytes = req.into_body().collect().await?.to_bytes();
                            let body: Value = serde_json::from_slice(&bytes).unwrap();
                            let n = {
                                let mut mints = s.mints.lock().unwrap();
                                mints.push(body.clone());
                                mints.len()
                            };
                            if body["repositories"] == json!(["slow"])
                                && body["permissions"]["contents"] == "read"
                            {
                                s.gate.acquire().await.unwrap().forget();
                            }
                            if body["repositories"] == json!(["missing"]) {
                                (
                                    422,
                                    json!({ "message": "There is at least one repository that does not exist" }),
                                )
                            } else {
                                (201, json!({ "token": format!("t{n}") }))
                            }
                        } else {
                            (404, json!({}))
                        };
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    }
                };
                tokio::spawn(
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            hyper_util::rt::TokioIo::new(tcp),
                            hyper::service::service_fn(answer),
                        )
                        .into_owned(),
                );
            }
        });
        let api = Api {
            base: format!("http://127.0.0.1:{port}"),
            user_agent: "test".into(),
            client: client(),
            metrics: None,
        };
        (api, stand)
    }

    fn want<'a>(repo: &'a str, purpose: Purpose) -> Want<'a> {
        Want {
            owner: "acme",
            repo: Some(repo),
            purpose,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_purpose_asks_for_its_own_permissions_for_one_repository() {
        let Some(pem) = key() else { return };
        let (api, stand) = stand_in().await;
        let Credential::App {
            id,
            key_pem,
            fetch,
            unmanaged,
            ..
        } = Credential::app("1", pem)
        else {
            unreachable!()
        };
        let managed = json!({ "contents": "write", "metadata": "read", "workflows": "write" });
        let tokens = Tokens::new(Credential::App {
            id,
            key_pem,
            installation_id: None,
            fetch,
            unmanaged,
            managed: Some(managed.clone()),
            scope: AppScope::Repository,
        });
        let pr = json!({ "pull_requests": "write", "contents": "read", "metadata": "read" });
        for (repo, purpose) in [
            ("a", Purpose::Fetch),
            ("b", Purpose::Push(Mode::Unmanaged)),
            ("c", Purpose::Push(Mode::Managed)),
            ("d", Purpose::Custom(pr.clone())),
        ] {
            tokens
                .token(&api, &want(repo, purpose), false)
                .await
                .unwrap();
        }
        let only = |repo| {
            let m = stand.mints_for(repo);
            assert_eq!(m.len(), 1, "{repo}: {m:?}");
            m[0]["permissions"].clone()
        };
        assert_eq!(only("a"), json!({ "contents": "read", "metadata": "read" }));
        assert_eq!(
            only("b"),
            json!({ "contents": "write", "metadata": "read" })
        );
        assert_eq!(only("c"), managed);
        assert_eq!(only("d"), pr);
        // The same repository for another purpose is another token; the same purpose again is the cached one.
        let push = tokens
            .token(&api, &want("a", Purpose::Push(Mode::Unmanaged)), false)
            .await
            .unwrap();
        let again = tokens
            .token(&api, &want("A", Purpose::Push(Mode::Unmanaged)), false)
            .await
            .unwrap();
        assert_eq!(push.value, again.value);
        assert_eq!(stand.mints_for("a").len(), 2);
        // `/readyz`'s token is for the whole installation, to fetch.
        tokens.get(&api, "acme").await.unwrap();
        let all = stand.mints.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            all,
            json!({ "permissions": { "contents": "read", "metadata": "read" } })
        );
        // The installation was looked up once, then remembered.
        assert_eq!(stand.lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A repository the App cannot reach is told apart, so the caller gets a 404.
        let e = tokens
            .token(&api, &want("missing", Purpose::Fetch), false)
            .await
            .unwrap_err();
        assert!(e.is::<Unreachable>(), "{e:#}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn installation_scope_names_no_repository_but_keeps_the_purpose() {
        let Some(pem) = key() else { return };
        let (api, stand) = stand_in().await;
        let mut credential = Credential::app("1", pem);
        if let Credential::App { scope, .. } = &mut credential {
            *scope = AppScope::Installation;
        }
        let tokens = Tokens::new(credential);
        let a = tokens
            .token(&api, &want("a", Purpose::Push(Mode::Unmanaged)), false)
            .await
            .unwrap();
        let b = tokens
            .token(&api, &want("b", Purpose::Push(Mode::Unmanaged)), false)
            .await
            .unwrap();
        assert_eq!(a.value, b.value, "one token serves every repository");
        tokens
            .token(&api, &want("a", Purpose::Push(Mode::Managed)), false)
            .await
            .unwrap();
        let mints = stand.mints.lock().unwrap().clone();
        assert_eq!(
            mints,
            vec![
                json!({ "permissions": { "contents": "write", "metadata": "read" } }),
                json!({})
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_mint_holds_up_only_its_own_key_and_one_key_mints_once() {
        let Some(pem) = key() else { return };
        let (api, stand) = stand_in().await;
        let api = Arc::new(api);
        let tokens = Arc::new(Tokens::new(Credential::app("1", pem)));
        let slow = |tokens: Arc<Tokens>, api: Arc<Api>| async move {
            tokens
                .token(&api, &want("slow", Purpose::Fetch), false)
                .await
                .unwrap()
                .value
        };
        let first = tokio::spawn(slow(tokens.clone(), api.clone()));
        let second = tokio::spawn(slow(tokens.clone(), api.clone()));
        // Wait until the slow mint has reached the stand-in (and stalls there).
        for _ in 0..200 {
            if !stand.mints_for("slow").is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(stand.mints_for("slow").len(), 1);
        // Another key mints meanwhile; the same repository for another purpose is another key too.
        for purpose in [Purpose::Fetch, Purpose::Push(Mode::Unmanaged)] {
            let repo = if purpose == Purpose::Fetch {
                "fast"
            } else {
                "slow"
            };
            tokio::time::timeout(
                Duration::from_secs(5),
                tokens.token(&api, &want(repo, purpose), false),
            )
            .await
            .expect("another key waited on the slow mint")
            .unwrap();
        }
        assert!(!first.is_finished() && !second.is_finished());
        stand.gate.add_permits(1);
        let (a, b) = (first.await.unwrap(), second.await.unwrap());
        assert_eq!(a, b, "the waiting request got the one mint's token");
        let slow_fetches = stand
            .mints_for("slow")
            .into_iter()
            .filter(|m| m["permissions"]["contents"] == "read")
            .count();
        assert_eq!(slow_fetches, 1, "concurrent requests for one key mint once");
    }

    #[test]
    fn the_cache_is_bounded_dropping_the_expired_then_the_soonest_to_expire() {
        let tokens = Tokens::new(Credential::app("1", "unused"));
        let key = |n: usize| Key {
            installation: 1,
            repo: Some(format!("r{n}")),
            permissions: String::new(),
        };
        let now = Instant::now();
        let fill = |expired: usize| {
            let mut map = tokens.tokens.lock().unwrap();
            map.clear();
            for n in 0..MAX_TOKENS {
                let until = if n < expired {
                    now - Duration::from_secs(1)
                } else {
                    now + Duration::from_secs(3600 + n as u64)
                };
                let entry = Entry {
                    value: format!("t{n}"),
                    until,
                    minted: now,
                };
                map.insert(key(n), Arc::new(Mutex::new(Some(entry))));
            }
        };
        fill(10);
        tokens.slot(key(MAX_TOKENS));
        let map = tokens.tokens.lock().unwrap();
        assert_eq!(map.len(), MAX_TOKENS - 10 + 1);
        assert!(!map.contains_key(&key(0)) && map.contains_key(&key(10)));
        drop(map);
        fill(0);
        tokens.slot(key(MAX_TOKENS));
        let map = tokens.tokens.lock().unwrap();
        assert_eq!(map.len(), MAX_TOKENS);
        assert!(!map.contains_key(&key(0)), "the soonest to expire went");
        assert!(map.contains_key(&key(1)) && map.contains_key(&key(MAX_TOKENS)));
    }
}
