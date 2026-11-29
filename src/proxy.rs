//! The request path: route, admit, (for an unmanaged push) read and check the commands, then stream to the upstream.

use crate::{
    audit::{self, Audit},
    callers::{self, Caller},
    config::{Config, Mode},
    limit::Limiter,
    metrics::Metrics,
    ownership::{Ledger, Reserve},
    pkt::{self, Command, Commands, Pusher, Refusal, Rule},
    report::{Report, Watch},
    upstream::{Api, Body, HttpClient, Minted, Purpose, Tokens, Unreachable, Want, full},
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
    time::{Duration, Instant, SystemTime},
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

impl Route {
    /// The git service, as a metrics label.
    pub fn service(&self) -> &'static str {
        match self.path.as_str() {
            "info/refs?service=git-upload-pack" => "advertise_upload_pack",
            "info/refs?service=git-receive-pack" => "advertise_receive_pack",
            "git-upload-pack" => "upload_pack",
            "git-receive-pack" => "receive_pack",
            _ => "other",
        }
    }

    /// The upstream token this request needs: receive-pack (its advertisement too) pushes in the request's mode; anything
    /// else fetches.
    pub fn want(&self) -> Want<'_> {
        let receive = self.push || self.path == "info/refs?service=git-receive-pack";
        Want {
            owner: &self.owner,
            repo: Some(&self.repo),
            purpose: if receive {
                Purpose::Push(self.mode)
            } else {
                Purpose::Fetch
            },
        }
    }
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
    let (owner, repo, rest, lfs) = match parts.as_slice() {
        [o, r, "info", "refs"] => (*o, *r, "info/refs", None),
        [o, r, s @ ("git-upload-pack" | "git-receive-pack")] => (*o, *r, *s, None),
        [o, r, "info", "lfs", tail @ ..] => {
            (*o, *r, "", Some(crate::lfs::route(method, tail, query)?))
        }
        _ => return None,
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !name_ok(owner, b"")
        || !name_ok(repo, b"._")
        || (!owners.is_empty() && !owners.iter().any(|o| o.eq_ignore_ascii_case(owner)))
    {
        return None;
    }
    let (path, push) = if let Some(p) = lfs {
        (p, false)
    } else if rest == "info/refs" {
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
    // `token <secret>` is how gh sends GH_ENTERPRISE_TOKEN.
    v.strip_prefix("Bearer ")
        .or_else(|| v.strip_prefix("token "))
        .map(|t| t.trim().to_string())
}

/// Who is calling, if anyone gitgate knows, and whether that caller may use `mode`.
pub fn identify<'a>(
    cfg: &'a Config,
    mode: Mode,
    ip: IpAddr,
    secret: Option<&str>,
) -> Result<&'a Caller, Option<&'a Caller>> {
    match callers::identify(&cfg.callers, ip, secret) {
        Some(c) if c.may(mode) => Ok(c),
        other => Err(other),
    }
}

/// Whether a caller may use a mode. Whatever admits managed also admits unmanaged.
pub fn admitted(cfg: &Config, mode: Mode, ip: IpAddr, secret: Option<&str>) -> bool {
    identify(cfg, mode, ip, secret).is_ok()
}

/// Everything a request needs. A reload (`SIGHUP`) builds a new `State` with the new configuration that shares the
/// long-lived parts (token cache, metrics, audit sinks, rate-limit buckets, ledger, TLS) with the old one.
pub struct State {
    pub cfg: Config,
    pub client: HttpClient,
    pub api: Api,
    pub tokens: Arc<Tokens>,
    pub metrics: Arc<Metrics>,
    pub audit: Arc<Audit>,
    pub limiter: Arc<Limiter>,
    /// The branch ownership ledger, when `GITGATE_UNMANAGED_BRANCH_OWNERSHIP` is on.
    pub ledger: Option<Ledger>,
    /// Approve-then-repush holds, when `GITGATE_HOLDS` is on.
    pub holds: Option<crate::holds::Holds>,
    /// The GitHub API leg's state.
    pub ghapi: Arc<crate::ghapi::Leg>,
    /// The fetch cache, when `GITGATE_CACHE_DIR` is set.
    pub cache: Option<Arc<crate::cache::Cache>>,
    /// Built-in TLS, when a certificate is configured.
    pub tls: Option<(Arc<crate::tls::Certs>, tokio_rustls::TlsAcceptor)>,
    /// The pack content policy, when `GITGATE_CONTENT_POLICY` is on.
    pub content: Option<Arc<crate::content::Checker>>,
    /// Git LFS transfer URLs handed out.
    pub lfs: Arc<crate::lfs::Lfs>,
    defaults: Arc<Defaults>,
}

/// Each repository's default branch, and when it was learned.
type Defaults = Mutex<HashMap<String, (Option<String>, Instant)>>;

/// The state requests are served with, swapped whole on a reload; a request keeps the state it started with.
pub struct Live {
    current: std::sync::RwLock<Arc<State>>,
}

impl Live {
    pub fn new(state: Arc<State>) -> Arc<Live> {
        Arc::new(Live {
            current: std::sync::RwLock::new(state),
        })
    }

    pub fn get(&self) -> Arc<State> {
        self.current.read().unwrap().clone()
    }

    /// Applies a new configuration. What cannot change while running (the listener, the credential, the state directory,
    /// the TLS files, the audit sinks) keeps its old value, with a warning.
    pub fn reload(&self, cfg: Config) {
        let old = self.get();
        let next = old.reloaded(cfg);
        *self.current.write().unwrap() = Arc::new(next);
        if let Some((certs, _)) = &old.tls {
            certs.reload(false);
        }
        tracing::info!("configuration reloaded");
    }
}

impl State {
    /// Builds the state and starts the audit sinks (inside a Tokio runtime). Panics if the state directory cannot be
    /// opened; see [`State::try_new`].
    pub fn new(cfg: Config) -> State {
        State::try_new(cfg).expect("gitgate state")
    }

    /// Builds the state: opens the ownership ledger if it is on, and starts the audit sinks (inside a Tokio runtime).
    pub fn try_new(cfg: Config) -> anyhow::Result<State> {
        let ledger = match (&cfg.state_dir, cfg.branch_ownership) {
            (Some(dir), true) => Some(Ledger::open(dir)?),
            _ => None,
        };
        let holds = match (&cfg.state_dir, cfg.holds) {
            (Some(dir), true) => Some(crate::holds::Holds::open(dir)?),
            _ => None,
        };
        let tls = match &cfg.tls {
            Some((cert, key)) => {
                let certs = crate::tls::Certs::open(cert.clone(), key.clone())?;
                let acceptor = certs.acceptor()?;
                Some((certs, acceptor))
            }
            None => None,
        };
        let client = crate::upstream::client();
        let metrics = Arc::new(Metrics::default());
        let api = Api {
            base: cfg.api.clone(),
            user_agent: cfg.user_agent.clone(),
            client: client.clone(),
            metrics: Some(metrics.clone()),
        };
        let tokens = Tokens::new(cfg.credential.clone());
        let audit = Audit::start(&cfg.audit, client.clone(), cfg.user_agent.clone());
        for (name, help) in [
            (
                "gitgate_requests_total",
                "Git requests admitted, by mode and caller.",
            ),
            (
                "gitgate_refused_callers_total",
                "Requests from callers not admitted to the mode.",
            ),
            (
                "gitgate_pushes_total",
                "Pushes by mode, caller and outcome: accepted, partial, rejected (upstream), refused (gitgate), failed.",
            ),
            (
                "gitgate_ref_updates_total",
                "Ref updates by mode and outcome: ok and ng as the upstream reported them, refused by gitgate.",
            ),
            ("gitgate_refused_pushes_total", "Pushes gitgate refused."),
            (
                "gitgate_upstream_errors_total",
                "Upstream requests that failed or timed out.",
            ),
            (
                "gitgate_policy_evaluated_total",
                "Would-be refusals of rules in report-only mode (GITGATE_POLICY_EVALUATE), by rule.",
            ),
            (
                "gitgate_rate_limited_total",
                "Requests refused by a caller's rate limit, by caller.",
            ),
            (
                "gitgate_token_retries_total",
                "Ref advertisements asked again because a just-minted token was not honoured yet.",
            ),
            (
                "gitgate_cache_requests_total",
                "Fetches the fetch cache saw: hit (mirror current), updated (mirror updated first), fallback (served upstream).",
            ),
            (
                "gitgate_cache_updates_total",
                "Fetch cache mirror updates (git fetch from the upstream), by result: ok, failed.",
            ),
            (
                "gitgate_cache_update_milliseconds_total",
                "Time spent updating fetch cache mirrors, in milliseconds.",
            ),
            (
                "gitgate_cache_evictions_total",
                "Fetch cache mirrors removed to stay under GITGATE_CACHE_MAX_BYTES.",
            ),
        ] {
            metrics.help(name, help);
        }
        for m in ["managed", "unmanaged"] {
            metrics.add("gitgate_refused_callers_total", &[("mode", m)], 0);
        }
        let content = cfg
            .content
            .clone()
            .map(|p| crate::content::Checker::new(p, &metrics))
            .transpose()?;
        for name in [
            "gitgate_refused_pushes_total",
            "gitgate_upstream_errors_total",
            "gitgate_token_retries_total",
        ] {
            metrics.add(name, &[], 0);
        }
        let lfs = crate::lfs::Lfs::new(&metrics);
        let cache = cfg
            .cache_dir
            .clone()
            .map(|d| Arc::new(crate::cache::Cache::new(d, cfg.cache_max_bytes)));
        Ok(State {
            cfg,
            client,
            api,
            tokens: Arc::new(tokens),
            metrics,
            audit: Arc::new(audit),
            limiter: Arc::new(Limiter::default()),
            ledger,
            holds,
            ghapi: Arc::new(crate::ghapi::Leg::default()),
            cache,
            tls,
            content: content.map(Arc::new),
            lfs: Arc::new(lfs),
            defaults: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// This state with a new configuration (see [`Live::reload`]).
    pub fn reloaded(&self, mut cfg: Config) -> State {
        let old = &self.cfg;
        let keep = |what: &str, changed: bool| {
            if changed {
                tracing::warn!("{what} changed: that takes a restart; the old value stays");
            }
        };
        keep("GITGATE_LISTEN", cfg.listen != old.listen);
        keep(
            "the upstream credential",
            format!("{:?}", cfg.credential) != format!("{:?}", old.credential),
        );
        keep(
            "GITGATE_STATE_DIR / GITGATE_UNMANAGED_BRANCH_OWNERSHIP / GITGATE_HOLDS",
            cfg.state_dir != old.state_dir
                || cfg.branch_ownership != old.branch_ownership
                || cfg.holds != old.holds,
        );
        keep(
            "GITGATE_TLS_CERT_FILE / GITGATE_TLS_KEY_FILE",
            cfg.tls != old.tls,
        );
        keep(
            "the audit sinks",
            cfg.audit.file != old.audit.file
                || cfg.audit.webhook != old.audit.webhook
                || cfg.audit.webhook_secret != old.audit.webhook_secret,
        );
        keep(
            "GITGATE_API / GITGATE_UPSTREAM",
            cfg.api != old.api || cfg.upstream != old.upstream,
        );
        keep(
            "GITGATE_CACHE_DIR / GITGATE_CACHE_MAX_BYTES",
            cfg.cache_dir != old.cache_dir || cfg.cache_max_bytes != old.cache_max_bytes,
        );
        cfg.listen = old.listen;
        cfg.credential = old.credential.clone();
        cfg.state_dir = old.state_dir.clone();
        cfg.branch_ownership = old.branch_ownership;
        cfg.holds = old.holds;
        cfg.tls = old.tls.clone();
        cfg.audit = old.audit.clone();
        cfg.api = old.api.clone();
        cfg.upstream = old.upstream.clone();
        keep(
            "the pack content policy (GITGATE_CONTENT_*, GITGATE_SPOOL_*)",
            format!("{:?}", cfg.content) != format!("{:?}", old.content),
        );
        cfg.content = old.content.clone();
        cfg.cache_dir = old.cache_dir.clone();
        cfg.cache_max_bytes = old.cache_max_bytes;
        let api = Api {
            base: cfg.api.clone(),
            user_agent: cfg.user_agent.clone(),
            client: self.client.clone(),
            metrics: Some(self.metrics.clone()),
        };
        State {
            cfg,
            client: self.client.clone(),
            api,
            tokens: self.tokens.clone(),
            metrics: self.metrics.clone(),
            audit: self.audit.clone(),
            limiter: self.limiter.clone(),
            ledger: self.ledger.clone(),
            holds: self.holds.clone(),
            ghapi: self.ghapi.clone(),
            cache: self.cache.clone(),
            lfs: self.lfs.clone(),
            content: self.content.clone(),
            tls: self.tls.clone(),
            defaults: self.defaults.clone(),
        }
    }

    pub(crate) async fn default_branch(
        &self,
        owner: &str,
        repo: &str,
        token: &str,
    ) -> anyhow::Result<Option<String>> {
        let key = format!("{owner}/{repo}");
        if let Some((b, at)) = self.defaults.lock().await.get(&key)
            && at.elapsed() < Duration::from_secs(600)
        {
            self.metrics
                .inc("gitgate_default_branch_lookups_total", &[("cache", "hit")]);
            return Ok(b.clone());
        }
        self.metrics
            .inc("gitgate_default_branch_lookups_total", &[("cache", "miss")]);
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

pub(crate) fn is_git_ua(ua: &str) -> bool {
    ua.strip_prefix("git/").is_some_and(|v| {
        v.starts_with(|c: char| c.is_ascii_digit())
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    })
}

/// The caller's `X-Request-Id` when it is short and plain, else a new random one.
pub fn request_id(headers: &HeaderMap) -> String {
    if let Some(v) = headers.get("x-request-id").and_then(|v| v.to_str().ok())
        && !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return v.to_string();
    }
    let mut b = [0u8; 8];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A push as gitgate saw it, for the audit log.
struct Push {
    request_id: String,
    caller: String,
    ip: IpAddr,
    mode: Mode,
    repo: String,
    started: Instant,
    commands: Vec<Command>,
    /// Refs a rule in report-only mode would have refused.
    evaluated: Vec<Refusal>,
    /// Branches this push newly claimed in the ownership ledger (released again unless the upstream takes them), and
    /// branches it deletes that the caller owns (released once the upstream deletes them).
    claimed: Vec<String>,
    deleting: Vec<String>,
    /// Refs let through by an approved hold, and the hold's id (used up once the ref lands).
    approved: Vec<(String, String)>,
}

impl Push {
    fn record(
        &self,
        decision: &'static str,
        reason: Option<String>,
        refs: Vec<audit::Ref>,
        outcome: &'static str,
    ) -> audit::Record {
        audit::Record {
            time: audit::rfc3339(SystemTime::now()),
            request_id: self.request_id.clone(),
            caller: self.caller.clone(),
            ip: self.ip.to_string(),
            mode: self.mode.as_str(),
            repo: self.repo.clone(),
            decision,
            reason,
            outcome,
            status: None,
            unpack: None,
            refs,
            bytes_up: 0,
            bytes_down: 0,
            ms: self.started.elapsed().as_millis() as u64,
        }
    }

    /// gitgate refused the push: nothing went upstream.
    fn refused(&self, state: &State, why: &str, refused: &[Refusal]) {
        let refs = self
            .commands
            .iter()
            .map(|c| audit::Ref {
                reference: c.reference.clone(),
                old: c.old.clone(),
                new: c.new.clone(),
                decision: "refused",
                reason: refused
                    .iter()
                    .find(|f| f.reference == c.reference)
                    .map(|f| f.why.clone()),
                upstream: None,
                upstream_reason: None,
            })
            .collect();
        let m = self.mode.as_str();
        state.metrics.inc("gitgate_refused_pushes_total", &[]);
        state.metrics.inc(
            "gitgate_pushes_total",
            &[
                ("mode", m),
                ("caller", &self.caller),
                ("outcome", "refused"),
            ],
        );
        state.metrics.add(
            "gitgate_ref_updates_total",
            &[("mode", m), ("outcome", "refused")],
            self.commands.len() as u64,
        );
        state
            .audit
            .record(&self.record("refused", Some(why.to_string()), refs, "refused"));
    }

    /// The push went upstream; the upstream's report (if any) says what became of each ref.
    fn forwarded(
        &self,
        state: &State,
        status: u16,
        report: Option<Report>,
        bytes_up: u64,
        bytes_down: u64,
        completed: bool,
    ) {
        let report = report.unwrap_or_default();
        let refs: Vec<audit::Ref> = self
            .commands
            .iter()
            .map(|c| {
                let (upstream, upstream_reason) = match report.status(&c.reference) {
                    Some(Ok(())) => (Some("ok"), None),
                    Some(Err(why)) => (Some("ng"), Some(why.clone())),
                    None => (None, None),
                };
                let evaluated = self.evaluated.iter().find(|f| f.reference == c.reference);
                audit::Ref {
                    reference: c.reference.clone(),
                    old: c.old.clone(),
                    new: c.new.clone(),
                    decision: if evaluated.is_some() {
                        "evaluated"
                    } else {
                        "forwarded"
                    },
                    reason: evaluated
                        .map(|f| format!("{} (report-only): {}", f.rule.as_str(), f.why)),
                    upstream,
                    upstream_reason,
                }
            })
            .collect();
        if let Some(holds) = &state.holds
            && !self.approved.is_empty()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let used: Vec<String> = self
                .approved
                .iter()
                .filter(|(r, _)| {
                    refs.iter()
                        .any(|x| &x.reference == r && x.upstream == Some("ok"))
                })
                .map(|(_, id)| id.clone())
                .collect();
            let holds = holds.clone();
            rt.spawn(async move {
                for id in used {
                    if let Err(e) = holds.consume(&id).await {
                        tracing::error!(hold = id, "holds: {e:#}");
                    }
                }
            });
        }
        if let Some(ledger) = &state.ledger
            && (!self.claimed.is_empty() || !self.deleting.is_empty())
        {
            let landed = |b: &str| {
                refs.iter().any(|r| {
                    r.reference.strip_prefix("refs/heads/") == Some(b) && r.upstream == Some("ok")
                })
            };
            let release: Vec<String> = self
                .claimed
                .iter()
                .filter(|b| !landed(b))
                .chain(self.deleting.iter().filter(|b| landed(b)))
                .cloned()
                .collect();
            if !release.is_empty()
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let (ledger, repo, caller) = (
                    ledger.clone(),
                    self.repo.to_ascii_lowercase(),
                    self.caller.clone(),
                );
                rt.spawn(async move {
                    for b in release {
                        if let Err(e) = ledger.release(&repo, &b, &caller).await {
                            tracing::error!(repo, branch = b, "ownership ledger: {e:#}");
                        }
                    }
                });
            }
        }
        let unpack_ok = report.unpack.as_deref() == Some("ok");
        let outcome = if status == 200 {
            audit::outcome(&refs, unpack_ok)
        } else {
            "failed"
        };
        let m = self.mode.as_str();
        state.metrics.inc(
            "gitgate_pushes_total",
            &[("mode", m), ("caller", &self.caller), ("outcome", outcome)],
        );
        for r in &refs {
            if let Some(u) = r.upstream {
                state
                    .metrics
                    .inc("gitgate_ref_updates_total", &[("mode", m), ("outcome", u)]);
            }
        }
        let mut rec = self.record("forwarded", None, refs, outcome);
        rec.status = Some(status);
        rec.unpack = report.unpack.clone();
        rec.bytes_up = bytes_up;
        rec.bytes_down = bytes_down;
        if !completed {
            rec.reason = Some("the response did not reach its end".into());
        } else if let Some(e) = report.errors.first() {
            rec.reason = Some(e.clone());
        }
        state.audit.record(&rec);
        if outcome != "accepted" {
            let ng: Vec<_> = rec
                .refs
                .iter()
                .filter(|r| r.upstream != Some("ok"))
                .map(|r| {
                    format!(
                        "{} ({})",
                        r.reference,
                        r.upstream_reason.as_deref().unwrap_or("no report")
                    )
                })
                .collect();
            tracing::info!(request_id = %self.request_id, caller = %self.caller, repo = %self.repo, outcome, refs = ?ng, "push not accepted upstream");
        }
    }
}

/// A push's response to the caller with git's own per-ref report (`! [remote rejected] <ref> (<why>)`).
fn in_band(
    commands: &[Command],
    capabilities: &[String],
    refused: &[Refusal],
    banner: &str,
) -> Response<Body> {
    let report = pkt::refusal_report(commands, capabilities, refused, banner);
    let mut res = Response::new(full(report));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-git-receive-pack-result".parse().unwrap(),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
    res
}

/// Turns holdable refusals into holds: a ref whose exact update was approved passes (and is returned with the hold's id);
/// any other holdable refusal is recorded as a hold and its reason says how to get it approved.
async fn hold_or_pass(
    holds: &crate::holds::Holds,
    cfg: &Config,
    p: &Push,
    refused: Vec<Refusal>,
) -> anyhow::Result<(Vec<Refusal>, Vec<(String, String)>)> {
    let (mut still, mut approved) = (vec![], vec![]);
    let now = crate::holds::now();
    for mut f in refused {
        let cmd = p.commands.iter().find(|c| c.reference == f.reference);
        let (Some(c), true) = (cmd, cfg.hold_rules.contains(&f.rule)) else {
            still.push(f);
            continue;
        };
        let id = crate::holds::id(
            &p.repo.to_ascii_lowercase(),
            &c.reference,
            &c.old,
            &c.new,
            &p.caller,
        );
        match holds.get(&id).await? {
            Some(h) if h.usable(now) => {
                tracing::info!(request_id = %p.request_id, hold = id, approved_by = h.approved_by.as_deref().unwrap_or(""), reference = %c.reference, "push let through by an approved hold");
                approved.push((c.reference.clone(), id));
                continue;
            }
            _ => {}
        }
        holds
            .request(crate::holds::Hold {
                id: id.clone(),
                repo: p.repo.to_ascii_lowercase(),
                reference: c.reference.clone(),
                old: c.old.clone(),
                new: c.new.clone(),
                caller: p.caller.clone(),
                reason: f.why.clone(),
                created: now,
                approved_by: None,
                approved_at: None,
                used: false,
            })
            .await?;
        f.why = format!(
            "{}; held for approval as {id}: ask an operator to approve it, then push the same commit again",
            f.why
        );
        still.push(f);
    }
    Ok((still, approved))
}

/// `GET /holds` and `POST /holds/<id>/approve`, for managed callers.
async fn serve_holds(
    state: &State,
    peer: SocketAddr,
    req: &Request<Incoming>,
    rid: &str,
) -> Response<Body> {
    let Some(holds) = &state.holds else {
        return text(
            StatusCode::NOT_FOUND,
            "gitgate: holds are off (GITGATE_HOLDS)",
        );
    };
    let ip = client_ip(peer.ip(), req.headers(), &state.cfg.trusted_proxies);
    let caller = callers::identify(&state.cfg.callers, ip, presented(req.headers()).as_deref());
    let Some(caller) = caller.filter(|c| c.managed) else {
        let mut res = text(
            StatusCode::UNAUTHORIZED,
            "gitgate: holds are for managed callers",
        );
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"gitgate\"".parse().unwrap(),
        );
        return res;
    };
    let json = |status: StatusCode, v: serde_json::Value| {
        let mut r = Response::new(full(format!("{v}\n")));
        *r.status_mut() = status;
        r.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        r
    };
    let path = req.uri().path();
    let result = match (req.method(), path.strip_prefix("/holds").unwrap_or("")) {
        (&Method::GET, "" | "/") => holds
            .open_holds()
            .await
            .map(|h| json(StatusCode::OK, serde_json::json!(h))),
        (&Method::POST, rest) if rest.starts_with('/') && rest.ends_with("/approve") => {
            let id = &rest[1..rest.len() - "/approve".len()];
            match holds.approve(id, &caller.name).await {
                Ok(Some(h)) => {
                    tracing::info!(request_id = rid, hold = id, by = %caller.name, repo = %h.repo, reference = %h.reference, "hold approved");
                    state.audit.write(&serde_json::json!({
                        "time": crate::audit::rfc3339(SystemTime::now()),
                        "kind": "hold_approval",
                        "request_id": rid,
                        "caller": caller.name,
                        "ip": ip.to_string(),
                        "hold": h,
                    }));
                    Ok(json(StatusCode::OK, serde_json::json!(h)))
                }
                Ok(None) => Ok(text(
                    StatusCode::NOT_FOUND,
                    format!("gitgate: no hold {id}"),
                )),
                Err(e) => Err(e),
            }
        }
        _ => Ok(text(
            StatusCode::NOT_FOUND,
            "gitgate: GET /holds, POST /holds/<id>/approve",
        )),
    };
    result.unwrap_or_else(|e| {
        tracing::error!(request_id = rid, "holds: {e:#}");
        text(
            StatusCode::SERVICE_UNAVAILABLE,
            "gitgate: the holds store is unavailable",
        )
    })
}

/// The ownership rule for an unmanaged push: a branch claimed by another caller is refused; an existing branch nobody
/// claimed is refused unless it is in the caller's own `{caller}` namespace; a new branch (or an unclaimed one in the
/// namespace) is to be claimed, and lands in `to_claim`.
fn ownership_refusals(
    commands: &[Command],
    owners: &HashMap<String, Option<String>>,
    who: &Pusher,
    to_claim: &mut Vec<String>,
) -> Vec<Refusal> {
    let mut out = vec![];
    for c in commands {
        let Some(b) = c.reference.strip_prefix("refs/heads/") else {
            continue;
        };
        let refuse = |why: String| Refusal {
            reference: c.reference.clone(),
            why,
            rule: Rule::Ownership,
        };
        match owners.get(b).cloned().flatten() {
            Some(o) if o == who.caller => {}
            Some(o) => out.push(refuse(format!(
                "unmanaged: {b} belongs to {o} (created through gitgate); push a branch of your own"
            ))),
            None if c.is_delete() => {}
            None if c.old.bytes().all(|x| x == b'0') || who.in_namespace(b) => to_claim.push(b.to_string()),
            None => out.push(refuse(format!(
                "unmanaged: {b} was not created through gitgate by {}; push a new branch of your own",
                who.caller
            ))),
        }
    }
    out
}

/// Whether `owner/repo` matches one of `globs` (lowercase `owner/repo` patterns); an empty list matches everything.
pub fn repo_allowed(globs: &[String], owner: &str, repo: &str) -> bool {
    let name = format!("{owner}/{repo}").to_ascii_lowercase();
    globs.is_empty() || globs.iter().any(|g| pkt::glob(g, &name))
}

/// The checks every admitted request passes before anything else: the caller's rate limit, the repository allowlist, and
/// (for a push's ref discovery) read-only mode. `Some` is the refusal to send.
fn admit_request(state: &State, caller: &Caller, r: &Route, rid: &str) -> Option<Response<Body>> {
    let cfg = &state.cfg;
    let who = caller.name.as_str();
    let per_minute = caller.scope.rate_per_minute.unwrap_or(cfg.rate_per_minute);
    if let Err(wait) = state.limiter.take(who, per_minute, cfg.rate_burst) {
        if cfg.policy.enforces(Rule::Rate) {
            state
                .metrics
                .inc("gitgate_rate_limited_total", &[("caller", who)]);
            tracing::info!(request_id = rid, caller = who, owner = %r.owner, repo = %r.repo, wait, "rate limited");
            let mut res = text(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "gitgate: caller {who} is over its rate limit ({per_minute} requests a minute); try again in {wait} s"
                ),
            );
            res.headers_mut()
                .insert(header::RETRY_AFTER, wait.to_string().parse().unwrap());
            return Some(res);
        }
        state
            .metrics
            .inc("gitgate_policy_evaluated_total", &[("rule", "rate")]);
        tracing::info!(
            request_id = rid,
            caller = who,
            "report-only: would rate-limit"
        );
    }
    let globs = if !caller.scope.repos.is_empty() {
        &caller.scope.repos
    } else if r.mode == Mode::Managed {
        &cfg.managed_repos
    } else {
        &cfg.unmanaged_repos
    };
    if !repo_allowed(globs, &r.owner, &r.repo) {
        if cfg.policy.enforces(Rule::Repos) {
            tracing::info!(request_id = rid, caller = who, mode = r.mode.as_str(), owner = %r.owner, repo = %r.repo, "repository not open to this caller");
            // The same answer as a repository that does not exist, so names are not revealed.
            return Some(text(
                StatusCode::NOT_FOUND,
                format!(
                    "{}/{}: not found, or not open to this caller; ask the operator to add it to the caller's repos",
                    r.owner, r.repo
                ),
            ));
        }
        state
            .metrics
            .inc("gitgate_policy_evaluated_total", &[("rule", "repos")]);
        tracing::info!(request_id = rid, caller = who, owner = %r.owner, repo = %r.repo, "report-only: repository not in the allowlist");
    }
    let read_only = r.mode == Mode::Unmanaged && (cfg.policy.read_only || caller.scope.read_only);
    if read_only
        && r.path == "info/refs?service=git-receive-pack"
        && cfg.policy.enforces(Rule::ReadOnly)
    {
        return Some(text(
            StatusCode::FORBIDDEN,
            format!(
                "gitgate: pushes are switched off for {who} for now (read-only); fetches still work. Ask an operator."
            ),
        ));
    }
    None
}

/// Reads a push body up to the end of its command section (at most `cap` bytes).
async fn read_head(body: &mut Incoming, cap: usize) -> Result<(BytesMut, Commands), hyper::Error> {
    let mut buf = BytesMut::new();
    loop {
        match pkt::read_commands(&buf) {
            Commands::Incomplete if buf.len() > cap => {
                return Ok((buf, Commands::Invalid("push commands too large".into())));
            }
            Commands::Incomplete => match body.frame().await {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        buf.extend_from_slice(&d);
                    }
                }
                Some(Err(e)) => return Err(e),
                None => {
                    return Ok((
                        buf,
                        Commands::Invalid("the push ended inside its commands".into()),
                    ));
                }
            },
            done => return Ok((buf, done)),
        }
    }
}

/// Delays before re-asking for a ref advertisement the upstream refused right after a token was minted.
const FRESH_RETRIES_MS: [u64; 4] = [500, 1000, 2000, 4000];

pub async fn handle(state: Arc<State>, peer: SocketAddr, req: Request<Incoming>) -> Response<Body> {
    let rid = request_id(req.headers());
    let mut res = serve(state, peer, req, &rid).await;
    if let Ok(v) = rid.parse() {
        res.headers_mut().insert("x-request-id", v);
    }
    res
}

async fn serve(
    state: Arc<State>,
    peer: SocketAddr,
    req: Request<Incoming>,
    rid: &str,
) -> Response<Body> {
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
            let mut s = state.metrics.render();
            s += &format!(
                "# TYPE gitgate_token_mints_total counter\ngitgate_token_mints_total{{result=\"ok\"}} {}\n\
                 gitgate_token_mints_total{{result=\"failed\"}} {}\n",
                state.tokens.mints.load(Relaxed),
                state.tokens.mint_failures.load(Relaxed)
            );
            s += &format!(
                "# TYPE gitgate_audit_dropped_total counter\ngitgate_audit_dropped_total {}",
                state.audit.dropped.load(Relaxed)
            );
            return text(StatusCode::OK, s);
        }
        _ => {}
    }
    if path == "/holds" || path.starts_with("/holds/") {
        return serve_holds(&state, peer, &req, rid).await;
    }
    if crate::ghapi::is_api(&path) {
        return crate::ghapi::serve(state, peer, req, rid).await;
    }
    if crate::lfs::is_transfer(&path) {
        return crate::lfs::transfer(&state, peer, req, rid).await;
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
    let m = r.mode.as_str();
    let caller = match identify(&state.cfg, r.mode, ip, presented(req.headers()).as_deref()) {
        Ok(c) => c,
        Err(known) => {
            state
                .metrics
                .inc("gitgate_refused_callers_total", &[("mode", m)]);
            tracing::info!(request_id = rid, %ip, mode = m, caller = known.map(|c| c.name.as_str()), owner = %r.owner, repo = %r.repo, "caller refused");
            if let Some(c) = known {
                return text(
                    StatusCode::FORBIDDEN,
                    format!(
                        "gitgate: caller {} may not use {m} mode; use the /unmanaged/ URL, or ask the operator for managed access",
                        c.name
                    ),
                );
            }
            let mut res = text(
                StatusCode::UNAUTHORIZED,
                format!(
                    "gitgate: {m} mode is not open to this caller (seen as {ip}). Send your gitgate secret as the password \
                     (for example with a git credential helper), or ask the operator to admit this address."
                ),
            );
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                "Basic realm=\"gitgate\"".parse().unwrap(),
            );
            return res;
        }
    };
    let who = caller.name.as_str();
    if let Some(res) = admit_request(&state, caller, &r, rid) {
        return res;
    }
    state
        .metrics
        .inc("gitgate_requests_total", &[("mode", m), ("caller", who)]);
    if crate::lfs::is_lfs(&r) {
        return crate::lfs::serve(&state, caller, &r, ip, req, rid).await;
    }
    let mut token: Minted = match state.tokens.token(&state.api, &r.want(), false).await {
        Ok(t) => t,
        // An App token for one repository cannot be minted for a repository the App cannot reach.
        Err(e) if e.is::<Unreachable>() => {
            tracing::info!(request_id = rid, owner = %r.owner, repo = %r.repo, "no token: {e:#}");
            return text(
                StatusCode::NOT_FOUND,
                format!(
                    "{}/{}: not found, or gitgate's credential cannot reach it; check the owner and repository name",
                    r.owner, r.repo
                ),
            );
        }
        Err(e) => {
            tracing::error!(request_id = rid, owner = %r.owner, "no token: {e:#}");
            return text(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitgate has no upstream credential right now; try again in a minute",
            );
        }
    };
    let (parts, mut body) = req.into_parts();

    // A push: its commands are read before a byte goes upstream (unmanaged: and checked).
    let mut head: Option<Bytes> = None;
    // The fetch cache serves a fetch from its mirror, or hands back what it read of the body to go upstream as usual.
    if let Some(cache) = &state.cache
        && r.path == "git-upload-pack"
    {
        match cache
            .serve(&state, &r, &token.value, &parts, &mut body, rid)
            .await
        {
            Ok(res) => return res,
            Err(read) => head = Some(read),
        }
    }
    let mut spooled: Option<(crate::content::Prefix, u64)> = None;
    let mut push: Option<Push> = None;
    if r.push {
        if r.mode == Mode::Unmanaged && parts.headers.contains_key(header::CONTENT_ENCODING) {
            state.metrics.inc("gitgate_refused_pushes_total", &[]);
            return text(
                StatusCode::FORBIDDEN,
                "unmanaged: a compressed push is not read, so it is refused; push without http.postBuffer tricks or gzip",
            );
        }
        let (buf, parsed) = if parts.headers.contains_key(header::CONTENT_ENCODING) {
            (BytesMut::new(), Commands::Invalid("compressed".into()))
        } else {
            match read_head(&mut body, state.cfg.max_command_bytes).await {
                Ok(x) => x,
                Err(e) => return text(StatusCode::BAD_REQUEST, format!("reading the push: {e}")),
            }
        };
        let mut p = Push {
            request_id: rid.to_string(),
            caller: who.to_string(),
            ip,
            mode: r.mode,
            repo: format!("{}/{}", r.owner, r.repo),
            started: Instant::now(),
            commands: vec![],
            evaluated: vec![],
            claimed: vec![],
            deleting: vec![],
            approved: vec![],
        };
        let capabilities = match parsed {
            Commands::Complete {
                commands,
                capabilities,
                ..
            } => {
                p.commands = commands;
                capabilities
            }
            Commands::Invalid(why) if r.mode == Mode::Unmanaged => {
                p.refused(&state, &why, &[]);
                tracing::info!(request_id = rid, %ip, caller = who, owner = %r.owner, repo = %r.repo, "push refused: {why}");
                return text(StatusCode::FORBIDDEN, format!("unmanaged: {why}"));
            }
            // Managed pushes are not policed: one gitgate cannot read still goes up, unattributed per ref.
            _ => vec![],
        };
        if r.mode == Mode::Unmanaged && !p.commands.is_empty() {
            let default = if state.cfg.policy.protect_default_branch {
                match state.default_branch(&r.owner, &r.repo, &token.value).await {
                    Ok(b) => Some(b),
                    Err(e) => {
                        tracing::warn!(request_id = rid, owner = %r.owner, repo = %r.repo, "default branch: {e:#}");
                        None
                    }
                }
            } else {
                Some(None)
            };
            let mut policy = state.cfg.policy.clone();
            policy.read_only |= caller.scope.read_only;
            let branches = if caller.scope.branches.is_empty() {
                &state.cfg.policy.branches
            } else {
                &caller.scope.branches
            };
            let repo_key = p.repo.to_ascii_lowercase();
            // Who holds each branch of the push, from the ownership ledger.
            let mut owners: HashMap<String, Option<String>> = HashMap::new();
            if let Some(ledger) = &state.ledger {
                for c in &p.commands {
                    if let Some(b) = c.reference.strip_prefix("refs/heads/") {
                        match ledger.owner(&repo_key, b).await {
                            Ok(o) => {
                                owners.insert(b.to_string(), o.map(|c| c.caller));
                            }
                            Err(e) => {
                                tracing::error!(request_id = rid, "ownership ledger: {e:#}");
                                return text(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "unmanaged: the branch ownership ledger is unavailable, so the push is refused; try again shortly",
                                );
                            }
                        }
                    }
                }
            }
            let owns = |b: &str| matches!(owners.get(b), Some(Some(o)) if o == who);
            let pusher = Pusher {
                caller: who,
                branches,
                owns: &owns,
            };
            let mut to_claim: Vec<String> = vec![];
            let found = match &default {
                Some(d) => {
                    let mut found = pkt::refusals(&p.commands, d.as_deref(), &policy, &pusher);
                    if state.ledger.is_some() {
                        found.extend(ownership_refusals(&p.commands, &owners, &pusher, &mut to_claim));
                    }
                    found
                }
                None => p
                    .commands
                    .iter()
                    .map(|c| Refusal {
                        reference: c.reference.clone(),
                        why: "unmanaged: could not learn the default branch, so the push is refused; try again shortly"
                            .to_string(),
                        rule: Rule::Protected,
                    })
                    .collect(),
            };
            let (refused, evaluated): (Vec<Refusal>, Vec<Refusal>) =
                found.into_iter().partition(|f| policy.enforces(f.rule));
            for f in &evaluated {
                state.metrics.inc(
                    "gitgate_policy_evaluated_total",
                    &[("rule", f.rule.as_str())],
                );
                tracing::info!(request_id = rid, caller = who, owner = %r.owner, repo = %r.repo, reference = %f.reference, rule = f.rule.as_str(), "report-only: would refuse: {}", f.why);
            }
            p.evaluated = evaluated;
            let mut refused = refused;
            if let Some(holds) = &state.holds
                && !refused.is_empty()
            {
                match hold_or_pass(holds, &state.cfg, &p, refused).await {
                    Ok((still, approved)) => {
                        refused = still;
                        p.approved = approved;
                    }
                    Err(e) => {
                        tracing::error!(request_id = rid, "holds: {e:#}");
                        return text(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "unmanaged: the holds store is unavailable, so the push is refused; try again shortly",
                        );
                    }
                }
            }
            if refused.is_empty()
                && let Some(content) = &state.content
            {
                let c = content
                    .check(
                        &state,
                        &r.owner,
                        &r.repo,
                        &p.commands,
                        &buf,
                        &mut body,
                        policy.enforces(Rule::Content),
                        rid,
                    )
                    .await;
                refused.extend(c.refused);
                p.evaluated.extend(c.evaluated);
                spooled = c.body;
            }
            if refused.is_empty()
                && let Some(ledger) = &state.ledger
                && !to_claim.is_empty()
            {
                let items: Vec<(&str, &str)> = to_claim
                    .iter()
                    .map(|b| (repo_key.as_str(), b.as_str()))
                    .collect();
                match ledger.reserve_all(&items, who, rid).await {
                    Ok(got) => {
                        for (b, g) in to_claim.iter().zip(&got) {
                            match g {
                                Reserve::New => p.claimed.push(b.clone()),
                                Reserve::Yours => {}
                                Reserve::Taken(c) => {
                                    let f = Refusal {
                                        reference: format!("refs/heads/{b}"),
                                        why: format!(
                                            "unmanaged: {b} belongs to {}; push a branch of your own",
                                            c.caller
                                        ),
                                        rule: Rule::Ownership,
                                    };
                                    if policy.enforces(Rule::Ownership) {
                                        refused.push(f);
                                    } else {
                                        p.evaluated.push(f);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(request_id = rid, "ownership ledger: {e:#}");
                        return text(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "unmanaged: the branch ownership ledger is unavailable, so the push is refused; try again shortly",
                        );
                    }
                }
            }
            p.deleting = p
                .commands
                .iter()
                .filter(|c| c.is_delete())
                .filter_map(|c| c.reference.strip_prefix("refs/heads/"))
                .filter(|b| owns(b))
                .map(String::from)
                .collect();
            if !refused.is_empty() {
                p.refused(&state, "policy", &refused);
                tracing::info!(request_id = rid, %ip, caller = who, owner = %r.owner, repo = %r.repo, refs = ?refused.iter().map(|f| &f.reference).collect::<Vec<_>>(), "push refused");
                return in_band(
                    &p.commands,
                    &capabilities,
                    &refused,
                    "gitgate: push refused (unmanaged mode; push a branch of your own)",
                );
            }
        }
        head = Some(buf.freeze());
        // A flush-only probe (git checks the endpoint before a large push) carries no commands: not a push to record.
        if !p.commands.is_empty() {
            push = Some(p);
        }
    }

    let ua = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|u| is_git_ua(u))
        .unwrap_or(&state.cfg.user_agent)
        .to_string();
    let bytes_up = Arc::new(AtomicU64::new(0));
    let mut body = Some(match head {
        Some(h) => {
            let counter = bytes_up.clone();
            // With the content policy, the bytes read and the spooled pack, in place of the bytes read.
            let first = match spooled {
                Some((s, n)) => {
                    counter.fetch_add(n, Relaxed);
                    s
                }
                None => {
                    counter.fetch_add(h.len() as u64, Relaxed);
                    stream::once(async move { Ok(Frame::data(h)) }).boxed()
                }
            };
            let rest = body.into_data_stream().map(move |r| {
                if let Ok(d) = &r {
                    counter.fetch_add(d.len() as u64, Relaxed);
                }
                r.map(Frame::data)
            });
            StreamBody::new(first.chain(rest)).boxed_unsync()
        }
        None => {
            let counter = bytes_up.clone();
            StreamBody::new(body.into_data_stream().map(move |r| {
                if let Ok(d) = &r {
                    counter.fetch_add(d.len() as u64, Relaxed);
                }
                r.map(Frame::data)
            }))
            .boxed_unsync()
        }
    });
    let advertisement = r.path.starts_with("info/refs");
    let started = Instant::now();
    let mut retries = 0;
    let res = loop {
        let mut up = Request::builder().method(parts.method.clone()).uri(format!(
            "{}/{}/{}.git/{}",
            state.cfg.upstream, r.owner, r.repo, r.path
        ));
        for h in PASS_UP {
            for v in parts.headers.get_all(h) {
                up = up.header(h, v);
            }
        }
        up = up.header(header::USER_AGENT, &ua);
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{}", token.value));
        up = up.header(header::AUTHORIZATION, format!("Basic {basic}"));
        let up = match up.body(body.take().unwrap_or_else(|| full(Bytes::new()))) {
            Ok(u) => u,
            Err(e) => return text(StatusCode::BAD_REQUEST, format!("{e}")),
        };
        let res = match tokio::time::timeout(state.cfg.upstream_timeout, state.client.request(up))
            .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                tracing::warn!(request_id = rid, owner = %r.owner, repo = %r.repo, "upstream: {e:#}");
                if let Some(p) = &push {
                    p.forwarded(&state, 502, None, bytes_up.load(Relaxed), 0, false);
                }
                return text(
                    StatusCode::BAD_GATEWAY,
                    "the upstream did not answer; try again",
                );
            }
            Err(_) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                if let Some(p) = &push {
                    p.forwarded(&state, 504, None, bytes_up.load(Relaxed), 0, false);
                }
                return text(
                    StatusCode::GATEWAY_TIMEOUT,
                    "the upstream timed out; try again",
                );
            }
        };
        let st = res.status();
        // A token GitHub has only just issued can be refused for a few seconds: ask again, minting anew once.
        if advertisement
            && (st == StatusCode::UNAUTHORIZED || st == StatusCode::NOT_FOUND)
            && token.fresh()
            && retries < FRESH_RETRIES_MS.len()
        {
            state.metrics.inc("gitgate_token_retries_total", &[]);
            tokio::time::sleep(Duration::from_millis(FRESH_RETRIES_MS[retries])).await;
            retries += 1;
            if retries == 2
                && let Ok(t) = state.tokens.token(&state.api, &r.want(), true).await
            {
                token = t;
            }
            continue;
        }
        break res;
    };
    let status = res.status();
    let service = r.service();
    let class = ["1xx", "2xx", "3xx", "4xx", "5xx"]
        .get((status.as_u16() / 100).saturating_sub(1) as usize)
        .copied()
        .unwrap_or("other");
    state
        .metrics
        .inc("gitgate_upstream_responses_total", &[("class", class)]);
    state.metrics.observe(
        "gitgate_upstream_seconds",
        &[("mode", m), ("service", service)],
        started.elapsed().as_secs_f64(),
    );
    tracing::info!(request_id = rid, %ip, mode = m, caller = who, owner = %r.owner, repo = %r.repo, path = %r.path, status = status.as_u16(), ms = started.elapsed().as_millis() as u64, "git");
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::NOT_FOUND {
        if let Some(p) = &push {
            p.forwarded(
                &state,
                status.as_u16(),
                None,
                bytes_up.load(Relaxed),
                0,
                true,
            );
        }
        let code = if status == StatusCode::UNAUTHORIZED {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::NOT_FOUND
        };
        return text(
            code,
            format!(
                "{}/{}: not found, or gitgate's credential cannot reach it; check the owner and repository name",
                r.owner, r.repo
            ),
        );
    }
    let (rp, rb) = res.into_parts();
    // Every response is watched as it streams: for the bytes and the time it took, and for a push, the report.
    let st = rp.status.as_u16();
    let watched = state.clone();
    let mode = r.mode;
    let rb: Body = Watch::new(
        rb.boxed_unsync(),
        push.is_some(),
        move |report, down, completed| {
            let (up, m) = (bytes_up.load(Relaxed), mode.as_str());
            let metrics = &watched.metrics;
            metrics.add(
                "gitgate_bytes_total",
                &[("mode", m), ("direction", "up")],
                up,
            );
            metrics.add(
                "gitgate_bytes_total",
                &[("mode", m), ("direction", "down")],
                down,
            );
            metrics.observe(
                "gitgate_request_seconds",
                &[("mode", m), ("service", service)],
                started.elapsed().as_secs_f64(),
            );
            if let Some(p) = push {
                p.forwarded(&watched, st, report, up, down, completed);
            }
        },
    )
    .boxed_unsync();
    let mut out = Response::new(rb);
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
        let lfs = post("/managed/acme/x.git/info/lfs/objects/batch").unwrap();
        assert_eq!(
            (lfs.mode, lfs.repo.as_str(), lfs.path.as_str(), lfs.push),
            (Mode::Managed, "x", "info/lfs/objects/batch", false)
        );
        assert!(crate::lfs::is_lfs(&lfs));
        assert_eq!(
            get("/acme/x.git/info/lfs/locks", Some("limit=1"), &org)
                .unwrap()
                .path,
            "info/lfs/locks?limit=1"
        );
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
            (Method::GET, "/acme/x/info/lfs/objects/batch", None),
            (Method::POST, "/acme/x/info/lfs/objects/other", None),
            (Method::POST, "/other/x/info/lfs/objects/batch", None),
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
    fn receive_pack_wants_a_push_token_and_everything_else_a_fetch_token() {
        let org = vec!["acme".to_string()];
        let want = |m: Method, p: &str, q: Option<&str>| {
            let r = route(&m, p, q, Mode::Unmanaged, &org).unwrap();
            (r.want().repo.map(String::from), r.want().purpose)
        };
        let fetch = (Some("demo".to_string()), Purpose::Fetch);
        let q = |s| Some(s);
        assert_eq!(
            want(
                Method::GET,
                "/acme/demo.git/info/refs",
                q("service=git-upload-pack")
            ),
            fetch
        );
        assert_eq!(
            want(Method::POST, "/managed/acme/demo.git/git-upload-pack", None),
            fetch
        );
        assert_eq!(
            want(
                Method::GET,
                "/acme/demo.git/info/refs",
                q("service=git-receive-pack")
            )
            .1,
            Purpose::Push(Mode::Unmanaged)
        );
        assert_eq!(
            want(Method::POST, "/managed/acme/demo/git-receive-pack", None).1,
            Purpose::Push(Mode::Managed)
        );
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
