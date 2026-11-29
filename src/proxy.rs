//! The request path: route, admit, (for an unmanaged push) read and check the commands, then stream to the upstream.

use crate::{
    config::{Access, Config, Mode},
    pkt::{self, Commands},
    upstream::{Api, Body, HttpClient, Tokens, full},
};
use base64::Engine;
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, body::Frame, body::Incoming, header,
};
use ipnet::IpNet;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub mode: Mode,
    pub owner: String,
    pub repo: String,
    /// The path after `<repo>.git/`, query included.
    pub path: String,
    pub push: bool,
}

fn name_ok(s: &str, extra: &[u8]) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || extra.contains(&b))
}

/// Which git request this is, or None for anything gitgate does not serve.
pub fn route(
    method: &Method,
    path: &str,
    query: Option<&str>,
    default_mode: Mode,
    owners: &[String],
) -> Option<Route> {
    let mut parts: Vec<&str> = path.strip_prefix('/')?.split('/').collect();
    let mode = match parts.first().and_then(|p| Mode::parse(p)) {
        Some(m) => {
            parts.remove(0);
            m
        }
        None => default_mode,
    };
    let (owner, repo, rest) = match parts.as_slice() {
        [o, r, "info", "refs"] => (*o, *r, "info/refs"),
        [o, r, s @ ("git-upload-pack" | "git-receive-pack")] => (*o, *r, *s),
        _ => return None,
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !name_ok(owner, b"")
        || !name_ok(repo, b"._")
        || (!owners.is_empty() && !owners.iter().any(|o| o.eq_ignore_ascii_case(owner)))
    {
        return None;
    }
    let (path, push) = if rest == "info/refs" {
        if method != Method::GET {
            return None;
        }
        let service = query?
            .split('&')
            .find_map(|kv| kv.strip_prefix("service="))?;
        match service {
            "git-upload-pack" | "git-receive-pack" => {
                (format!("info/refs?service={service}"), false)
            }
            _ => return None,
        }
    } else {
        if method != Method::POST || query.is_some() {
            return None;
        }
        (rest.to_string(), rest == "git-receive-pack")
    };
    Some(Route {
        mode,
        owner: owner.into(),
        repo: repo.into(),
        path,
        push,
    })
}

/// The caller's address: the peer, or, behind a trusted proxy, the last `X-Forwarded-For` hop that is not one.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    if !trusted.iter().any(|n| n.contains(&peer)) {
        return peer;
    }
    let hops = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect::<Vec<_>>();
    for hop in hops.iter().rev() {
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) if trusted.iter().any(|n| n.contains(&ip)) => continue,
            Ok(ip) => return ip,
            Err(_) => return peer,
        }
    }
    peer
}

/// The secret a caller presents: a Basic password (any user name) or a Bearer token.
pub fn presented(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if let Some(b) = v.strip_prefix("Basic ") {
        let raw = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()?,
        )
        .ok()?;
        return raw.split_once(':').map(|(_, p)| p.to_string());
    }
    v.strip_prefix("Bearer ").map(|t| t.trim().to_string())
}

fn eq_ct(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn grants(access: &Access, ip: IpAddr, secret: Option<&str>) -> bool {
    access.from.iter().any(|n| n.contains(&ip))
        || matches!((&access.secret, secret), (Some(want), Some(got)) if eq_ct(want, got))
}

/// Whether a caller may use a mode. Whatever admits managed also admits unmanaged.
pub fn admitted(cfg: &Config, mode: Mode, ip: IpAddr, secret: Option<&str>) -> bool {
    grants(&cfg.managed, ip, secret)
        || (mode == Mode::Unmanaged && grants(&cfg.unmanaged, ip, secret))
}

#[derive(Default)]
pub struct Metrics {
    pub requests: [AtomicU64; 2],
    pub pushes: [AtomicU64; 2],
    pub refused_pushes: AtomicU64,
    pub refused_callers: AtomicU64,
    pub upstream_errors: AtomicU64,
}

impl Metrics {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (i, m) in ["managed", "unmanaged"].iter().enumerate() {
            s += &format!(
                "gitgate_requests_total{{mode=\"{m}\"}} {}\n",
                self.requests[i].load(Relaxed)
            );
            s += &format!(
                "gitgate_pushes_total{{mode=\"{m}\"}} {}\n",
                self.pushes[i].load(Relaxed)
            );
        }
        s += &format!(
            "gitgate_refused_pushes_total {}\n",
            self.refused_pushes.load(Relaxed)
        );
        s += &format!(
            "gitgate_refused_callers_total {}\n",
            self.refused_callers.load(Relaxed)
        );
        s += &format!(
            "gitgate_upstream_errors_total {}\n",
            self.upstream_errors.load(Relaxed)
        );
        s
    }
}

pub struct State {
    pub cfg: Config,
    pub client: HttpClient,
    pub api: Api,
    pub tokens: Tokens,
    pub metrics: Metrics,
    defaults: Mutex<HashMap<String, (Option<String>, Instant)>>,
}

impl State {
    pub fn new(cfg: Config) -> State {
        let client = crate::upstream::client();
        let api = Api {
            base: cfg.api.clone(),
            user_agent: cfg.user_agent.clone(),
            client: client.clone(),
        };
        let tokens = Tokens::new(cfg.credential.clone());
        State {
            cfg,
            client,
            api,
            tokens,
            metrics: Metrics::default(),
            defaults: Mutex::new(HashMap::new()),
        }
    }

    async fn default_branch(
        &self,
        owner: &str,
        repo: &str,
        token: &str,
    ) -> anyhow::Result<Option<String>> {
        let key = format!("{owner}/{repo}");
        if let Some((b, at)) = self.defaults.lock().await.get(&key)
            && at.elapsed() < Duration::from_secs(600)
        {
            return Ok(b.clone());
        }
        let (status, v) = self
            .api
            .call(Method::GET, &format!("/repos/{owner}/{repo}"), token, None)
            .await?;
        if status != 200 {
            anyhow::bail!("GET /repos/{key}: {status}");
        }
        let b = v["default_branch"].as_str().map(String::from);
        self.defaults
            .lock()
            .await
            .insert(key, (b.clone(), Instant::now()));
        Ok(b)
    }
}

fn text(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let mut r = Response::new(full(format!("{}\n", msg.into())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap(),
    );
    r
}

const PASS_UP: [&str; 6] = [
    "accept",
    "accept-encoding",
    "content-encoding",
    "content-length",
    "content-type",
    "git-protocol",
];
const PASS_DOWN: [&str; 6] = [
    "cache-control",
    "content-encoding",
    "content-length",
    "content-type",
    "expires",
    "pragma",
];

fn is_git_ua(ua: &str) -> bool {
    ua.strip_prefix("git/").is_some_and(|v| {
        v.starts_with(|c: char| c.is_ascii_digit())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    })
}

pub async fn handle(state: Arc<State>, peer: SocketAddr, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_string();
    match (req.method(), path.as_str()) {
        (&Method::GET, "/healthz") => return text(StatusCode::OK, "ok"),
        (&Method::GET, "/readyz") => {
            let owner = state.cfg.owners.first().cloned().unwrap_or_default();
            return match state.tokens.get(&state.api, &owner).await {
                Ok(_) => text(StatusCode::OK, "ready"),
                Err(e) => {
                    tracing::warn!("readyz: {e:#}");
                    text(StatusCode::SERVICE_UNAVAILABLE, "no upstream credential")
                }
            };
        }
        (&Method::GET, "/metrics") => {
            return text(StatusCode::OK, state.metrics.render().trim_end());
        }
        _ => {}
    }
    let Some(r) = route(
        req.method(),
        &path,
        req.uri().query(),
        state.cfg.default_mode,
        &state.cfg.owners,
    ) else {
        return text(
            StatusCode::NOT_FOUND,
            "gitgate serves git over HTTP: /[managed|unmanaged/]<owner>/<repo>.git",
        );
    };
    let ip = client_ip(peer.ip(), req.headers(), &state.cfg.trusted_proxies);
    let mode_i = (r.mode == Mode::Unmanaged) as usize;
    if !admitted(&state.cfg, r.mode, ip, presented(req.headers()).as_deref()) {
        state.metrics.refused_callers.fetch_add(1, Relaxed);
        tracing::info!(%ip, mode = r.mode.as_str(), owner = %r.owner, repo = %r.repo, "caller refused");
        let mut res = text(
            StatusCode::UNAUTHORIZED,
            format!(
                "gitgate: {} mode is not open to this caller",
                r.mode.as_str()
            ),
        );
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"gitgate\"".parse().unwrap(),
        );
        return res;
    }
    state.metrics.requests[mode_i].fetch_add(1, Relaxed);
    if r.push {
        state.metrics.pushes[mode_i].fetch_add(1, Relaxed);
    }
    let token = match state.tokens.get(&state.api, &r.owner).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(owner = %r.owner, "no token: {e:#}");
            return text(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitgate has no upstream credential right now",
            );
        }
    };
    let (parts, mut body) = req.into_parts();

    // An unmanaged push: its commands are read and checked before a byte goes upstream.
    let mut head: Option<Bytes> = None;
    if r.mode == Mode::Unmanaged && r.push {
        if parts.headers.contains_key(header::CONTENT_ENCODING) {
            return text(
                StatusCode::FORBIDDEN,
                "unmanaged: a compressed push is not read, so it is refused",
            );
        }
        let mut buf = BytesMut::new();
        let parsed = loop {
            match pkt::read_commands(&buf) {
                Commands::Incomplete if buf.len() > state.cfg.max_command_bytes => {
                    break Commands::Invalid("push commands too large".into());
                }
                Commands::Incomplete => match body.frame().await {
                    Some(Ok(f)) => {
                        if let Ok(d) = f.into_data() {
                            buf.extend_from_slice(&d);
                        }
                    }
                    Some(Err(e)) => {
                        return text(StatusCode::BAD_REQUEST, format!("reading the push: {e}"));
                    }
                    None => break Commands::Invalid("the push ended inside its commands".into()),
                },
                done => break done,
            }
        };
        let (commands, capabilities) = match parsed {
            Commands::Complete {
                commands,
                capabilities,
                ..
            } => (commands, capabilities),
            Commands::Invalid(why) => {
                state.metrics.refused_pushes.fetch_add(1, Relaxed);
                return text(StatusCode::FORBIDDEN, format!("unmanaged: {why}"));
            }
            Commands::Incomplete => unreachable!(),
        };
        let default = if state.cfg.policy.protect_default_branch {
            match state.default_branch(&r.owner, &r.repo, &token).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(owner = %r.owner, repo = %r.repo, "default branch: {e:#}");
                    return text(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "unmanaged: could not learn the default branch, so the push is refused",
                    );
                }
            }
        } else {
            None
        };
        let refused = pkt::refusals(&commands, default.as_deref(), &state.cfg.policy);
        if !refused.is_empty() {
            state.metrics.refused_pushes.fetch_add(1, Relaxed);
            tracing::info!(%ip, owner = %r.owner, repo = %r.repo, refs = ?refused.iter().map(|(r, _)| r).collect::<Vec<_>>(), "push refused");
            let report = pkt::refusal_report(
                &commands,
                &capabilities,
                &refused,
                "gitgate: push refused (unmanaged mode; push a branch of your own)",
            );
            let mut res = Response::new(full(report));
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-result".parse().unwrap(),
            );
            res.headers_mut()
                .insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
            return res;
        }
        head = Some(buf.freeze());
    }

    let mut up = Request::builder().method(parts.method.clone()).uri(format!(
        "{}/{}/{}.git/{}",
        state.cfg.upstream, r.owner, r.repo, r.path
    ));
    for h in PASS_UP {
        for v in parts.headers.get_all(h) {
            up = up.header(h, v);
        }
    }
    let ua = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|u| is_git_ua(u))
        .unwrap_or(&state.cfg.user_agent);
    up = up.header(header::USER_AGENT, ua);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
    up = up.header(header::AUTHORIZATION, format!("Basic {basic}"));
    let up_body: Body = match head {
        Some(h) => {
            let rest = body.into_data_stream().map(|r| r.map(Frame::data));
            StreamBody::new(stream::once(async move { Ok(Frame::data(h)) }).chain(rest))
                .boxed_unsync()
        }
        None => body.boxed_unsync(),
    };
    let up = match up.body(up_body) {
        Ok(u) => u,
        Err(e) => return text(StatusCode::BAD_REQUEST, format!("{e}")),
    };
    let started = Instant::now();
    let res = match tokio::time::timeout(state.cfg.upstream_timeout, state.client.request(up)).await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            state.metrics.upstream_errors.fetch_add(1, Relaxed);
            tracing::warn!(owner = %r.owner, repo = %r.repo, "upstream: {e:#}");
            return text(StatusCode::BAD_GATEWAY, "the upstream did not answer");
        }
        Err(_) => {
            state.metrics.upstream_errors.fetch_add(1, Relaxed);
            return text(StatusCode::GATEWAY_TIMEOUT, "the upstream timed out");
        }
    };
    let status = res.status();
    tracing::info!(%ip, mode = r.mode.as_str(), owner = %r.owner, repo = %r.repo, path = %r.path, status = status.as_u16(), ms = started.elapsed().as_millis() as u64, "git");
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::NOT_FOUND {
        let code = if status == StatusCode::UNAUTHORIZED {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::NOT_FOUND
        };
        return text(
            code,
            format!(
                "{}/{}: not found, or gitgate's credential cannot reach it",
                r.owner, r.repo
            ),
        );
    }
    let (rp, rb) = res.into_parts();
    let mut out = Response::new(rb.boxed_unsync());
    *out.status_mut() = rp.status;
    for h in PASS_DOWN {
        for v in rp.headers.get_all(h) {
            out.headers_mut().append(h, v.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let none: Vec<String> = vec![];
        let org = vec!["acme".to_string()];
        let get =
            |p: &str, q: Option<&str>, o: &[String]| route(&Method::GET, p, q, Mode::Unmanaged, o);
        let post = |p: &str| route(&Method::POST, p, None, Mode::Unmanaged, &org);
        let r = get(
            "/acme/infra.git/info/refs",
            Some("service=git-upload-pack"),
            &org,
        )
        .unwrap();
        assert_eq!(
            (r.mode, r.repo.as_str(), r.path.as_str(), r.push),
            (
                Mode::Unmanaged,
                "infra",
                "info/refs?service=git-upload-pack",
                false
            )
        );
        assert_eq!(
            post("/managed/acme/x.y/git-receive-pack").unwrap().mode,
            Mode::Managed
        );
        assert!(post("/unmanaged/acme/x/git-receive-pack").unwrap().push);
        assert!(get("/other/x/info/refs", Some("service=git-upload-pack"), &none).is_some());
        for (m, p, q) in [
            (
                Method::GET,
                "/other/x/info/refs",
                Some("service=git-upload-pack"),
            ),
            (Method::GET, "/acme/x/info/refs", None),
            (
                Method::GET,
                "/acme/x/info/refs",
                Some("service=git-upload-archive"),
            ),
            (
                Method::POST,
                "/acme/x/info/refs",
                Some("service=git-upload-pack"),
            ),
            (Method::GET, "/acme/x/git-upload-pack", None),
            (Method::POST, "/acme/x/git-upload-pack", Some("a=1")),
            (Method::POST, "/acme/x/info/lfs/objects/batch", None),
            (
                Method::GET,
                "/acme/../info/refs",
                Some("service=git-upload-pack"),
            ),
            (
                Method::GET,
                "/acme/.x/info/refs",
                Some("service=git-upload-pack"),
            ),
            (
                Method::GET,
                "/managed/managed/acme/x/info/refs",
                Some("service=git-upload-pack"),
            ),
            (
                Method::GET,
                "/admin/acme/x/info/refs",
                Some("service=git-upload-pack"),
            ),
        ] {
            assert!(
                route(&m, p, q, Mode::Unmanaged, &org).is_none(),
                "{m} {p} {q:?}"
            );
        }
    }

    #[test]
    fn forwarded_for_only_from_trusted_proxies() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "1.2.3.4, 100.64.0.9, 10.0.0.2".parse().unwrap(),
        );
        assert_eq!(
            client_ip("10.0.0.1".parse().unwrap(), &h, &trusted),
            "100.64.0.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip("8.8.8.8".parse().unwrap(), &h, &trusted),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn secrets_and_user_agents() {
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("x:s3cret")
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(presented(&h).as_deref(), Some("s3cret"));
        assert!(is_git_ua("git/2.43.0"));
        assert!(!is_git_ua("git/2.43.0 (evil)"));
        assert!(!is_git_ua("curl/8"));
    }
}
