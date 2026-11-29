//! Git LFS: the batch API and the locks API, forwarded with gitgate's credential like git itself; optionally the object
//! transfers too (`GITGATE_LFS_PROXY_TRANSFERS`), for clients that can reach only gitgate.
//!
//! A download batch takes a fetch token; an upload batch and the locks API take a push token of the request's mode. In
//! unmanaged mode an upload batch is held to `GITGATE_UNMANAGED_LFS_UPLOAD` and `GITGATE_LFS_MAX_OBJECT_BYTES` before it
//! goes upstream. The batch API's JSON bodies are small and buffered (with a cap); transfers stream.

use crate::{
    audit,
    callers::Caller,
    config::{self, Mode},
    metrics::Metrics,
    pkt::Rule,
    proxy::{self, Route, State},
    upstream::{Body, Minted, Purpose, Unreachable, Want, full},
};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, body::Incoming, header};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

/// The batch and locks APIs' media type.
pub const MEDIA: &str = "application/vnd.git-lfs+json";
/// The most a batch or locks request body may be (a batch of 100 objects is about 10 KiB).
const MAX_REQUEST: usize = 1 << 20;
/// The most an upstream batch or locks response may be (each object carries signed URLs and headers).
const MAX_RESPONSE: usize = 16 << 20;
/// Transfer URLs kept at once; expired ones are dropped first.
const MAX_TRANSFERS: usize = 100_000;
/// How long a transfer URL lives when the upstream names no `expires_in`, and the most it may live.
const TRANSFER_LIFE: Duration = Duration::from_secs(15 * 60);
const TRANSFER_LIFE_MAX: Duration = Duration::from_secs(60 * 60);
/// Delays before re-asking a batch the upstream refused right after its token was minted.
const FRESH_RETRIES_MS: [u64; 4] = [500, 1000, 2000, 4000];

/// The LFS path (after `<repo>.git/`) of a request gitgate serves, or None. `tail` is the path after `info/lfs/`.
pub fn route(method: &Method, tail: &[&str], query: Option<&str>) -> Option<String> {
    let id_ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    let path = match (method, tail) {
        (&Method::POST, ["objects", "batch"]) => "objects/batch".to_string(),
        (&Method::POST | &Method::GET, ["locks"]) => "locks".to_string(),
        (&Method::POST, ["locks", "verify"]) => "locks/verify".to_string(),
        (&Method::POST, ["locks", id, "unlock"]) if id_ok(id) => format!("locks/{id}/unlock"),
        _ => return None,
    };
    match query {
        None => Some(format!("info/lfs/{path}")),
        // Listing locks takes `path`, `id`, `cursor`, `limit` and `refspec`, URL-encoded.
        Some(q)
            if method == Method::GET
                && path == "locks"
                && q.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"%=&._-+~".contains(&b)) =>
        {
            Some(format!("info/lfs/locks?{q}"))
        }
        _ => None,
    }
}

/// Whether a routed request is an LFS one (served by [`serve`]).
pub fn is_lfs(r: &Route) -> bool {
    r.path.starts_with("info/lfs/")
}

/// Whether a path is a transfer URL gitgate handed out (served by [`transfer`]).
pub fn is_transfer(path: &str) -> bool {
    path.starts_with("/lfs-transfer/")
}

/// One object of a batch request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub oid: String,
    pub size: u64,
}

/// What gitgate does with an upload batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Forward it as it is.
    Allow,
    /// Refuse the whole batch (`403`, the batch API's top-level error).
    RefuseBatch(String),
    /// Refuse these objects (by index, with why); the others go upstream. Each refused object is answered with the batch
    /// API's per-object error (`422`), which git-lfs prints with the object's id.
    RefuseObjects(Vec<(usize, String)>),
}

/// The unmanaged upload policy. Managed uploads are not policed.
pub fn upload_verdict(cfg: &config::Lfs, mode: Mode, objects: &[Object]) -> Verdict {
    if mode == Mode::Managed {
        return Verdict::Allow;
    }
    if !cfg.unmanaged_upload {
        return Verdict::RefuseBatch(
            "gitgate: Git LFS uploads are switched off in unmanaged mode (GITGATE_UNMANAGED_LFS_UPLOAD); push without \
             LFS objects, or ask an operator"
                .into(),
        );
    }
    let Some(max) = cfg.max_object_bytes else {
        return Verdict::Allow;
    };
    let over: Vec<(usize, String)> = objects
        .iter()
        .enumerate()
        .filter(|(_, o)| o.size > max)
        .map(|(i, o)| {
            (
                i,
                format!(
                    "gitgate: this object is {} bytes, over the {max}-byte limit for LFS objects in unmanaged mode \
                     (GITGATE_LFS_MAX_OBJECT_BYTES)",
                    o.size
                ),
            )
        })
        .collect();
    if over.is_empty() {
        Verdict::Allow
    } else {
        Verdict::RefuseObjects(over)
    }
}

/// A batch request's operation and objects, or why it is not one.
pub fn parse_batch(v: &Value) -> Result<(&'static str, Vec<Object>), String> {
    let op = match v["operation"].as_str() {
        Some("download") => "download",
        Some("upload") => "upload",
        _ => return Err("a batch request's operation is download or upload".into()),
    };
    let objects = v["objects"]
        .as_array()
        .ok_or("a batch request names its objects")?
        .iter()
        .map(|o| match (o["oid"].as_str(), o["size"].as_u64()) {
            (Some(oid), Some(size)) if !oid.is_empty() && oid.len() <= 128 => Ok(Object {
                oid: oid.to_string(),
                size,
            }),
            _ => Err("each object of a batch request has an oid and a size".to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((op, objects))
}

/// A transfer URL's upstream request, kept for a short time.
#[derive(Debug, Clone)]
struct Transfer {
    action: &'static str,
    href: String,
    header: Vec<(String, String)>,
    /// The caller the URL was issued to, and in which mode.
    caller: String,
    mode: Mode,
    /// For an upload, the object's declared size: the upload must be that long.
    size: Option<u64>,
    until: Instant,
}

/// The transfer URLs handed out (`GITGATE_LFS_PROXY_TRANSFERS`), by their random id.
pub struct Lfs {
    transfers: Mutex<HashMap<String, Transfer>>,
}

impl Lfs {
    pub fn new(metrics: &Metrics) -> Lfs {
        metrics.help(
            "gitgate_lfs_batches_total",
            "Git LFS batch requests by mode, operation and decision: forwarded, partial (some objects refused), \
             refused (by gitgate), failed (the upstream did not answer, or refused gitgate's credential).",
        );
        metrics.help(
            "gitgate_lfs_transfers_total",
            "Git LFS object transfers streamed through gitgate (GITGATE_LFS_PROXY_TRANSFERS), by action.",
        );
        Lfs {
            transfers: Mutex::new(HashMap::new()),
        }
    }

    /// Keeps `t` and returns its new id, or None when too many are kept.
    fn insert(&self, t: Transfer) -> Option<String> {
        let mut map = self.transfers.lock().unwrap();
        if map.len() >= MAX_TRANSFERS {
            let now = Instant::now();
            map.retain(|_, t| t.until > now);
            if map.len() >= MAX_TRANSFERS {
                return None;
            }
        }
        let mut b = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).ok()?;
        let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
        map.insert(id.clone(), t);
        Some(id)
    }

    fn get(&self, id: &str) -> Option<Transfer> {
        let mut map = self.transfers.lock().unwrap();
        match map.get(id) {
            Some(t) if t.until > Instant::now() => Some(t.clone()),
            Some(_) => {
                map.remove(id);
                None
            }
            None => None,
        }
    }
}

/// A batch-API JSON error: `{"message": ...}`.
fn error(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let mut r = Response::new(full(json!({ "message": msg.into() }).to_string()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, MEDIA.parse().unwrap());
    r
}

fn reply(status: StatusCode, v: &Value) -> Response<Body> {
    let mut r = Response::new(full(v.to_string()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, MEDIA.parse().unwrap());
    r
}

/// Serves an admitted LFS request (`r` from [`route`]; the caller passed `admit_request`).
pub async fn serve(
    state: &Arc<State>,
    caller: &Caller,
    r: &Route,
    ip: IpAddr,
    req: Request<Incoming>,
    rid: &str,
) -> Response<Body> {
    let started = Instant::now();
    let cfg = &state.cfg;
    let (parts, body) = req.into_parts();
    let read_only = r.mode == Mode::Unmanaged
        && (cfg.policy.read_only || caller.scope.read_only)
        && cfg.policy.enforces(Rule::ReadOnly);
    let body = if parts.method == Method::POST {
        match Limited::new(body, MAX_REQUEST).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => {
                return error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "gitgate: the LFS request body is too large or broken off",
                );
            }
        }
    } else {
        Bytes::new()
    };
    let ua = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|u| u.starts_with("git-lfs/") && u.bytes().all(|b| (b' '..=b'~').contains(&b)))
        .unwrap_or(&cfg.user_agent)
        .to_string();

    if r.path != "info/lfs/objects/batch" {
        // The locks API: listing and verifying read; creating and unlocking write.
        let writes = parts.method == Method::POST && r.path != "info/lfs/locks/verify";
        if read_only && writes {
            return error(
                StatusCode::FORBIDDEN,
                format!(
                    "gitgate: pushes are switched off for {} for now (read-only), and with them LFS locks",
                    caller.name
                ),
            );
        }
        return match call(
            state,
            r,
            Purpose::Push(r.mode),
            parts.method,
            body,
            &ua,
            rid,
        )
        .await
        {
            Ok((status, headers, bytes)) => passthrough(status, &headers, bytes),
            Err(res) => *res,
        };
    }

    let ctype = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !(ctype.starts_with(MEDIA) || ctype.starts_with("application/json")) {
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("gitgate: a batch request is {MEDIA}"),
        );
    }
    let mut request: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "gitgate: the batch request is not JSON",
            );
        }
    };
    let (op, objects) = match parse_batch(&request) {
        Ok(x) => x,
        Err(why) => return error(StatusCode::UNPROCESSABLE_ENTITY, format!("gitgate: {why}")),
    };
    let m = r.mode.as_str();
    let count = |decision: &str| {
        state.metrics.inc(
            "gitgate_lfs_batches_total",
            &[("mode", m), ("operation", op), ("decision", decision)],
        );
    };
    let record =
        |decision: &'static str, refused: usize, reason: Option<String>, status: Option<u16>| {
            count(decision);
            if op == "upload" {
                state.audit.record_lfs(&audit::LfsBatch {
                    kind: "lfs_batch",
                    time: audit::rfc3339(SystemTime::now()),
                    request_id: rid.to_string(),
                    caller: caller.name.clone(),
                    ip: ip.to_string(),
                    mode: m,
                    repo: format!("{}/{}", r.owner, r.repo),
                    operation: op,
                    objects: objects.len(),
                    bytes: objects.iter().map(|o| o.size).sum(),
                    refused,
                    decision,
                    reason,
                    status,
                    ms: started.elapsed().as_millis() as u64,
                });
            }
        };

    let mut refused: Vec<(usize, String)> = vec![];
    let purpose = if op == "upload" {
        if read_only {
            let why = format!(
                "gitgate: pushes are switched off for {} for now (read-only); fetches still work. Ask an operator.",
                caller.name
            );
            record("refused", objects.len(), Some("read-only".into()), None);
            return error(StatusCode::FORBIDDEN, why);
        }
        match upload_verdict(&cfg.lfs, r.mode, &objects) {
            Verdict::Allow => {}
            Verdict::RefuseBatch(why) => {
                tracing::info!(request_id = rid, %ip, caller = %caller.name, owner = %r.owner, repo = %r.repo, "LFS upload refused: {why}");
                record("refused", objects.len(), Some(why.clone()), None);
                return error(StatusCode::FORBIDDEN, why);
            }
            Verdict::RefuseObjects(over) => refused = over,
        }
        Purpose::Push(r.mode)
    } else {
        Purpose::Fetch
    };
    let errors: Vec<Value> = refused
        .iter()
        .map(|(i, why)| {
            let o = &objects[*i];
            json!({ "oid": o.oid, "size": o.size, "error": { "code": 422, "message": why } })
        })
        .collect();
    if !refused.is_empty() {
        tracing::info!(request_id = rid, %ip, caller = %caller.name, owner = %r.owner, repo = %r.repo, refused = refused.len(), of = objects.len(), "LFS objects refused");
        if refused.len() == objects.len() {
            record("refused", refused.len(), Some(refused[0].1.clone()), None);
            return reply(
                StatusCode::OK,
                &json!({ "transfer": "basic", "objects": errors }),
            );
        }
        if let Some(list) = request["objects"].as_array_mut() {
            let mut i = 0;
            list.retain(|_| {
                let keep = !refused.iter().any(|(j, _)| *j == i);
                i += 1;
                keep
            });
        }
    }
    let decision = if refused.is_empty() {
        "forwarded"
    } else {
        "partial"
    };
    let (status, headers, bytes) = match call(
        state,
        r,
        purpose,
        Method::POST,
        Bytes::from(request.to_string()),
        &ua,
        rid,
    )
    .await
    {
        Ok(x) => x,
        Err(res) => {
            record(
                "failed",
                refused.len(),
                Some("the upstream did not answer, or refused gitgate's credential".into()),
                Some(res.status().as_u16()),
            );
            return *res;
        }
    };
    record(
        decision,
        refused.len(),
        refused.first().map(|(_, w)| w.clone()),
        Some(status.as_u16()),
    );
    if status != StatusCode::OK || (errors.is_empty() && !cfg.lfs.proxy_transfers) {
        return passthrough(status, &headers, bytes);
    }
    let mut v: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return passthrough(status, &headers, bytes),
    };
    if cfg.lfs.proxy_transfers {
        let Some(base) = base_url(state, &parts.headers, &parts.uri) else {
            return error(
                StatusCode::BAD_REQUEST,
                "gitgate: no Host in the request to build transfer URLs from; set GITGATE_LFS_TRANSFER_BASE_URL",
            );
        };
        let sizes: HashMap<&str, u64> = objects.iter().map(|o| (o.oid.as_str(), o.size)).collect();
        if let Err(res) = rewrite(
            state,
            &mut v,
            &base,
            caller,
            r.mode,
            parts.headers.get(header::AUTHORIZATION),
            &sizes,
        ) {
            return *res;
        }
    }
    if let Some(list) = v["objects"].as_array_mut() {
        list.extend(errors);
    }
    reply(StatusCode::OK, &v)
}

/// The upstream's answer as it is, but for its content type and length.
fn passthrough(status: StatusCode, headers: &HeaderMap, bytes: Bytes) -> Response<Body> {
    let mut out = Response::new(full(bytes));
    *out.status_mut() = status;
    for h in [
        header::CONTENT_TYPE,
        header::CACHE_CONTROL,
        header::RETRY_AFTER,
    ] {
        if let Some(v) = headers.get(&h) {
            out.headers_mut().insert(h, v.clone());
        }
    }
    out
}

/// Sends a batch or locks request upstream with gitgate's credential (`purpose`'s token) and reads the answer (at most
/// [`MAX_RESPONSE`] bytes). `Err` is the response to send instead.
async fn call(
    state: &Arc<State>,
    r: &Route,
    purpose: Purpose,
    method: Method,
    body: Bytes,
    ua: &str,
    rid: &str,
) -> Result<(StatusCode, HeaderMap, Bytes), Box<Response<Body>>> {
    let want = Want {
        owner: &r.owner,
        repo: Some(&r.repo),
        purpose,
    };
    let unreachable = || {
        error(
            StatusCode::NOT_FOUND,
            format!(
                "{}/{}: not found, or gitgate's credential cannot reach it; check the owner and repository name",
                r.owner, r.repo
            ),
        )
    };
    let mut token: Minted = match state.tokens.token(&state.api, &want, false).await {
        Ok(t) => t,
        Err(e) if e.is::<Unreachable>() => {
            tracing::info!(request_id = rid, owner = %r.owner, repo = %r.repo, "no token: {e:#}");
            return Err(Box::new(unreachable()));
        }
        Err(e) => {
            tracing::error!(request_id = rid, owner = %r.owner, "no token: {e:#}");
            return Err(Box::new(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "gitgate has no upstream credential right now; try again in a minute",
            )));
        }
    };
    let uri = format!(
        "{}/{}/{}.git/{}",
        state.cfg.upstream, r.owner, r.repo, r.path
    );
    let mut retries = 0;
    let started = Instant::now();
    loop {
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{}", token.value));
        let mut up = Request::builder()
            .method(method.clone())
            .uri(&uri)
            .header(header::ACCEPT, MEDIA)
            .header(header::USER_AGENT, ua)
            .header(header::AUTHORIZATION, format!("Basic {basic}"));
        if method == Method::POST {
            up = up.header(header::CONTENT_TYPE, MEDIA);
        }
        let up = match up.body(full(body.clone())) {
            Ok(u) => u,
            Err(e) => {
                return Err(Box::new(error(
                    StatusCode::BAD_REQUEST,
                    format!("gitgate: {e}"),
                )));
            }
        };
        let res = match tokio::time::timeout(state.cfg.upstream_timeout, state.client.request(up))
            .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                tracing::warn!(request_id = rid, owner = %r.owner, repo = %r.repo, "upstream: {e:#}");
                return Err(Box::new(error(
                    StatusCode::BAD_GATEWAY,
                    "the upstream did not answer; try again",
                )));
            }
            Err(_) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                return Err(Box::new(error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "the upstream timed out; try again",
                )));
            }
        };
        let status = res.status();
        if (status == StatusCode::UNAUTHORIZED || status == StatusCode::NOT_FOUND)
            && token.fresh()
            && retries < FRESH_RETRIES_MS.len()
        {
            state.metrics.inc("gitgate_token_retries_total", &[]);
            tokio::time::sleep(Duration::from_millis(FRESH_RETRIES_MS[retries])).await;
            retries += 1;
            if retries == 2
                && let Ok(t) = state.tokens.token(&state.api, &want, true).await
            {
                token = t;
            }
            continue;
        }
        tracing::info!(request_id = rid, mode = r.mode.as_str(), owner = %r.owner, repo = %r.repo, path = %r.path, status = status.as_u16(), ms = started.elapsed().as_millis() as u64, "lfs");
        // A 401 would make git-lfs ask its user for a password that cannot help: gitgate's credential is the problem.
        if status == StatusCode::UNAUTHORIZED {
            return Err(Box::new(error(
                StatusCode::FORBIDDEN,
                format!(
                    "{}/{}: gitgate's credential is not allowed this; ask an operator",
                    r.owner, r.repo
                ),
            )));
        }
        if status == StatusCode::NOT_FOUND && r.path == "info/lfs/objects/batch" {
            return Err(Box::new(unreachable()));
        }
        let (parts, body) = res.into_parts();
        return match Limited::new(body, MAX_RESPONSE).collect().await {
            Ok(b) => Ok((status, parts.headers, b.to_bytes())),
            Err(_) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                Err(Box::new(error(
                    StatusCode::BAD_GATEWAY,
                    "gitgate: the upstream's LFS answer was too large or broken off",
                )))
            }
        };
    }
}

/// Where clients reach gitgate: `GITGATE_LFS_TRANSFER_BASE_URL`, else the request's host, over https when gitgate serves
/// TLS itself or (with `GITGATE_TRUSTED_PROXIES` set) a proxy says `X-Forwarded-Proto: https`.
fn base_url(state: &State, headers: &HeaderMap, uri: &hyper::Uri) -> Option<String> {
    if let Some(b) = &state.cfg.lfs.transfer_base_url {
        return Some(b.clone());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| uri.authority().map(|a| a.to_string()))?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]_".contains(&b))
    {
        return None;
    }
    // Believed only when gitgate is configured to sit behind a proxy.
    let proxied_https = !state.cfg.trusted_proxies.is_empty()
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
    let scheme = if state.tls.is_some() || proxied_https {
        "https"
    } else {
        "http"
    };
    Some(format!("{scheme}://{host}"))
}

/// Replaces each action's href with a gitgate transfer URL and keeps the original (href and headers) server-side. The new
/// action carries the caller's own `Authorization` (so the transfer is admitted as the same caller), nothing of the
/// upstream's.
fn rewrite(
    state: &State,
    v: &mut Value,
    base: &str,
    caller: &Caller,
    mode: Mode,
    auth: Option<&hyper::header::HeaderValue>,
    sizes: &HashMap<&str, u64>,
) -> Result<(), Box<Response<Body>>> {
    let Some(objects) = v["objects"].as_array_mut() else {
        return Ok(());
    };
    for o in objects {
        let size = o["oid"].as_str().and_then(|oid| sizes.get(oid).copied());
        let Some(actions) = o.get_mut("actions").and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, a) in actions.iter_mut() {
            let action = match name.as_str() {
                "download" => "download",
                "upload" => "upload",
                "verify" => "verify",
                _ => continue,
            };
            let Some(href) = a["href"].as_str().map(String::from) else {
                continue;
            };
            let header: Vec<(String, String)> = a["header"]
                .as_object()
                .map(|h| {
                    h.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let life = a["expires_in"]
                .as_u64()
                .filter(|s| *s > 0)
                .map(Duration::from_secs)
                .unwrap_or(TRANSFER_LIFE)
                .min(TRANSFER_LIFE_MAX);
            let Some(id) = state.lfs.insert(Transfer {
                action,
                href,
                header,
                caller: caller.name.clone(),
                mode,
                size: if action == "upload" { size } else { None },
                until: Instant::now() + life,
            }) else {
                return Err(Box::new(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "gitgate: too many LFS transfers in flight; try again shortly",
                )));
            };
            let mut new = json!({
                "href": format!("{base}/lfs-transfer/{id}"),
                "expires_in": life.as_secs(),
            });
            if let Some(auth) = auth.and_then(|a| a.to_str().ok()) {
                new["header"] = json!({ "Authorization": auth });
            }
            *a = new;
        }
    }
    Ok(())
}

/// Streams one object transfer (a URL [`rewrite`] handed out) to its upstream href, in both directions, unbuffered.
pub async fn transfer(
    state: &Arc<State>,
    peer: SocketAddr,
    req: Request<Incoming>,
    rid: &str,
) -> Response<Body> {
    let id = req
        .uri()
        .path()
        .trim_start_matches("/lfs-transfer/")
        .to_string();
    let Some(t) = state.lfs.get(&id) else {
        return error(
            StatusCode::NOT_FOUND,
            "gitgate: this LFS transfer URL is unknown or expired; run the git lfs command again",
        );
    };
    let ip = proxy::client_ip(peer.ip(), req.headers(), &state.cfg.trusted_proxies);
    match proxy::identify(
        &state.cfg,
        t.mode,
        ip,
        proxy::presented(req.headers()).as_deref(),
    ) {
        Ok(c) if c.name == t.caller => {}
        _ => {
            tracing::info!(request_id = rid, %ip, "LFS transfer refused: not the caller it was issued to");
            return error(
                StatusCode::FORBIDDEN,
                "gitgate: this LFS transfer URL was issued to another caller",
            );
        }
    }
    let method = match t.action {
        "download" => Method::GET,
        "upload" => Method::PUT,
        _ => Method::POST,
    };
    if req.method() != method {
        return error(
            StatusCode::METHOD_NOT_ALLOWED,
            format!("gitgate: this LFS {} URL takes {method}", t.action),
        );
    }
    if let Some(size) = t.size {
        let declared = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared != Some(size) {
            return error(
                StatusCode::BAD_REQUEST,
                format!(
                    "gitgate: this upload must be {size} bytes, with a Content-Length, as its batch said"
                ),
            );
        }
    }
    let (parts, body) = req.into_parts();
    let mut up = Request::builder().method(method).uri(&t.href);
    for h in [header::CONTENT_TYPE, header::CONTENT_LENGTH, header::ACCEPT] {
        if let Some(v) = parts.headers.get(&h) {
            up = up.header(h, v);
        }
    }
    for (k, v) in &t.header {
        up = up.header(k.as_str(), v.as_str());
    }
    let up = match up.body(body.boxed_unsync()) {
        Ok(u) => u,
        Err(e) => {
            return error(
                StatusCode::BAD_GATEWAY,
                format!("gitgate: the transfer URL: {e}"),
            );
        }
    };
    let started = Instant::now();
    let res = match tokio::time::timeout(state.cfg.upstream_timeout, state.client.request(up)).await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            state.metrics.inc("gitgate_upstream_errors_total", &[]);
            tracing::warn!(request_id = rid, action = t.action, "LFS transfer: {e:#}");
            return error(
                StatusCode::BAD_GATEWAY,
                "the LFS storage did not answer; try again",
            );
        }
        Err(_) => {
            state.metrics.inc("gitgate_upstream_errors_total", &[]);
            return error(
                StatusCode::GATEWAY_TIMEOUT,
                "the LFS storage timed out; try again",
            );
        }
    };
    state
        .metrics
        .inc("gitgate_lfs_transfers_total", &[("action", t.action)]);
    tracing::info!(request_id = rid, %ip, caller = %t.caller, action = t.action, status = res.status().as_u16(), ms = started.elapsed().as_millis() as u64, "lfs transfer");
    let (rp, rb) = res.into_parts();
    let mut out = Response::new(rb.boxed_unsync());
    *out.status_mut() = rp.status;
    for h in [
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::ETAG,
        header::CACHE_CONTROL,
    ] {
        if let Some(v) = rp.headers.get(&h) {
            out.headers_mut().insert(h, v.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let post = |t: &[&str]| route(&Method::POST, t, None);
        assert_eq!(
            post(&["objects", "batch"]).as_deref(),
            Some("info/lfs/objects/batch")
        );
        assert_eq!(post(&["locks"]).as_deref(), Some("info/lfs/locks"));
        assert_eq!(
            post(&["locks", "verify"]).as_deref(),
            Some("info/lfs/locks/verify")
        );
        assert_eq!(
            post(&["locks", "a-1", "unlock"]).as_deref(),
            Some("info/lfs/locks/a-1/unlock")
        );
        assert_eq!(
            route(&Method::GET, &["locks"], Some("path=a%2Fb&limit=10")).as_deref(),
            Some("info/lfs/locks?path=a%2Fb&limit=10")
        );
        assert_eq!(
            route(&Method::GET, &["locks"], None).as_deref(),
            Some("info/lfs/locks")
        );
        for (m, t, q) in [
            (Method::GET, &["objects", "batch"][..], None),
            (Method::POST, &["objects", "batch"][..], Some("a=1")),
            (Method::POST, &["objects"][..], None),
            (Method::POST, &["locks", "..", "unlock"][..], None),
            (Method::POST, &["locks", "", "unlock"][..], None),
            (Method::DELETE, &["locks"][..], None),
            (Method::GET, &["locks"][..], Some("a=<b>")),
            (Method::POST, &["locks"][..], Some("a=1")),
            (Method::PUT, &["objects", "x"][..], None),
        ] {
            let got = route(&m, t, q);
            assert!(got.is_none(), "{m} {t:?} {q:?}: {got:?}");
        }
    }

    fn objs(sizes: &[u64]) -> Vec<Object> {
        sizes
            .iter()
            .enumerate()
            .map(|(i, s)| Object {
                oid: format!("{i:064x}"),
                size: *s,
            })
            .collect()
    }

    #[test]
    fn upload_policy() {
        let open = config::Lfs::default();
        assert_eq!(
            upload_verdict(&open, Mode::Unmanaged, &objs(&[1 << 40])),
            Verdict::Allow
        );
        let capped = config::Lfs {
            max_object_bytes: Some(100),
            ..Default::default()
        };
        assert_eq!(
            upload_verdict(&capped, Mode::Unmanaged, &objs(&[100, 50])),
            Verdict::Allow
        );
        let Verdict::RefuseObjects(over) =
            upload_verdict(&capped, Mode::Unmanaged, &objs(&[10, 101, 5, 1000]))
        else {
            panic!()
        };
        assert_eq!(over.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![1, 3]);
        assert!(
            over[0].1.contains("101 bytes, over the 100-byte limit"),
            "{}",
            over[0].1
        );
        // Managed is not policed.
        assert_eq!(
            upload_verdict(&capped, Mode::Managed, &objs(&[1000])),
            Verdict::Allow
        );
        let off = config::Lfs {
            unmanaged_upload: false,
            ..Default::default()
        };
        assert!(
            matches!(upload_verdict(&off, Mode::Unmanaged, &objs(&[1])), Verdict::RefuseBatch(w) if w.contains("GITGATE_UNMANAGED_LFS_UPLOAD"))
        );
        assert_eq!(
            upload_verdict(&off, Mode::Managed, &objs(&[1])),
            Verdict::Allow
        );
    }

    #[test]
    fn parses_batches() {
        let (op, o) = parse_batch(&json!({
            "operation": "upload", "transfers": ["basic"],
            "objects": [{ "oid": "ab", "size": 3 }]
        }))
        .unwrap();
        assert_eq!(
            (op, o),
            (
                "upload",
                vec![Object {
                    oid: "ab".into(),
                    size: 3
                }]
            )
        );
        for bad in [
            json!({ "operation": "delete", "objects": [] }),
            json!({ "operation": "upload" }),
            json!({ "operation": "upload", "objects": [{ "oid": "ab", "size": -1 }] }),
            json!({ "operation": "download", "objects": [{ "size": 1 }] }),
        ] {
            assert!(parse_batch(&bad).is_err(), "{bad}");
        }
    }
}
