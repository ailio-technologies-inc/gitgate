//! The fetch cache (`GITGATE_CACHE_DIR`): a local bare mirror per repository that serves clones and fetches, while every
//! request is still authorized, and its refs learned, upstream.
//!
//! Ref discovery (`info/refs`) and protocol v2 `ls-refs` always go upstream. A `git-upload-pack` POST that fetches is
//! served by a local `git upload-pack --stateless-rpc` on the mirror, but only after gitgate asked the upstream, with its
//! own fetch token, for the repository's branches and tags, brought the mirror to exactly those (one `git fetch` at a time
//! per repository), and checked that every object the caller wants is one of those tips. Anything else (a want the
//! upstream did not just advertise, an error, no `git`) goes upstream as if there were no cache.

use crate::{
    proxy::{Route, State},
    upstream::{Body, full},
};
use base64::Engine;
use bytes::{Bytes, BytesMut};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::{Method, Request, Response, StatusCode, body::Frame, body::Incoming, header};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

/// The most of a request body read before giving up on serving it locally (it then streams upstream as usual).
const MAX_BODY: usize = 8 << 20;
/// The most a gzipped request body may inflate to.
const MAX_INFLATED: usize = 64 << 20;

/// A repository's branches and tags, refname to object id.
type Refs = BTreeMap<String, String>;

/// What the upstream just advertised: the branch and tag tips, and the objects annotated tags peel to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Advertised {
    pub tips: Refs,
    pub peeled: HashSet<String>,
}

impl Advertised {
    fn has(&self, oid: &str) -> bool {
        self.peeled.contains(oid) || self.tips.values().any(|t| t == oid)
    }
}

/// What a `git-upload-pack` request body asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Ask {
    /// A fetch (protocol v0/v1, or v2 `command=fetch`): the object ids and (v2 `want-ref`) refs wanted.
    Fetch {
        wants: Vec<String>,
        want_refs: Vec<String>,
    },
    /// Anything else (v2 `ls-refs`, `object-info`, ...): it goes upstream.
    Other,
}

/// Reads the pkt-lines of `body` (data lines only; flush, delim and response-end are skipped). None if malformed.
fn lines(body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = vec![];
    let mut i = 0;
    while i < body.len() {
        let len = usize::from_str_radix(std::str::from_utf8(body.get(i..i + 4)?).ok()?, 16).ok()?;
        if len < 4 {
            i += 4;
            continue;
        }
        out.push(body.get(i + 4..i + len)?);
        i += len;
    }
    Some(out)
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What an upload-pack request asks for. None when it cannot be read.
pub fn ask(body: &[u8]) -> Option<Ask> {
    let lines = lines(body)?;
    let text = |l: &[u8]| {
        String::from_utf8_lossy(l)
            .trim_end_matches('\n')
            .to_string()
    };
    let first = text(lines.first()?);
    if let Some(cmd) = first.strip_prefix("command=")
        && cmd != "fetch"
    {
        return Some(Ask::Other);
    }
    let (mut wants, mut want_refs) = (vec![], vec![]);
    for l in &lines {
        let l = text(l);
        if let Some(w) = l.strip_prefix("want ") {
            let oid = w.split(' ').next().unwrap_or("");
            if !is_oid(oid) {
                return None;
            }
            wants.push(oid.to_ascii_lowercase());
        } else if let Some(r) = l.strip_prefix("want-ref ") {
            want_refs.push(r.to_string());
        }
    }
    if wants.is_empty() && want_refs.is_empty() {
        return None;
    }
    Some(Ask::Fetch { wants, want_refs })
}

/// Reads a v2 `ls-refs` answer (`<oid> <ref>[ peeled:<oid>]...`): the branches and tags.
pub fn parse_ls_refs(body: &[u8]) -> Option<Advertised> {
    let mut a = Advertised::default();
    for l in lines(body)? {
        let l = std::str::from_utf8(l).ok()?.trim_end_matches('\n');
        let mut parts = l.split(' ');
        let (oid, name) = (parts.next()?, parts.next()?);
        if !is_oid(oid) {
            return None;
        }
        if !(name.starts_with("refs/heads/") || name.starts_with("refs/tags/")) {
            continue;
        }
        for attr in parts {
            if let Some(p) = attr.strip_prefix("peeled:") {
                a.peeled.insert(p.to_string());
            }
        }
        a.tips.insert(name.to_string(), oid.to_string());
    }
    Some(a)
}

/// Inflates a gzipped body, refusing more than [`MAX_INFLATED`] bytes.
pub fn gunzip(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    flate2::read::GzDecoder::new(b)
        .take(MAX_INFLATED as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= MAX_INFLATED).then_some(out)
}

/// One repository's mirror.
struct Repo {
    path: PathBuf,
    /// The mirror's refs as last read, held while it is updated (one update at a time); None until read.
    refs: tokio::sync::Mutex<Option<Refs>>,
    /// Requests streaming from the mirror right now (it is not evicted under them).
    active: AtomicUsize,
    /// When the mirror was last used (Unix seconds), to touch its `gitgate-used` file at most once a minute.
    used: AtomicU64,
}

/// One request streaming from a mirror.
struct Active(Arc<Repo>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

pub struct Cache {
    dir: PathBuf,
    max_bytes: Option<u64>,
    repos: Mutex<HashMap<String, Arc<Repo>>>,
    /// Whether a fallback was logged at warn already (later ones log at debug).
    warned: AtomicBool,
    evicting: Arc<AtomicBool>,
}

/// Why a request was not served from the mirror.
struct Fallback(String);

impl<E: std::fmt::Display> From<E> for Fallback {
    fn from(e: E) -> Fallback {
        Fallback(e.to_string())
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// git, isolated from the system's and the user's configuration (no `insteadOf` rewrites, no credential helpers), with
/// `config` passed in the environment (so a token is never on a command line or in a file).
fn git(config: &[(&str, &str)]) -> Command {
    let mut c = Command::new("git");
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_TRACE_REDACT", "1")
        .env_remove("GIT_CURL_VERBOSE")
        .env_remove("GIT_TRACE_CURL")
        .env_remove("GIT_DIR")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env("GIT_CONFIG_COUNT", config.len().to_string())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for (i, (k, v)) in config.iter().enumerate() {
        c.env(format!("GIT_CONFIG_KEY_{i}"), k)
            .env(format!("GIT_CONFIG_VALUE_{i}"), v);
    }
    c
}

/// Runs git; its stderr (trimmed) is the error.
async fn run(mut c: Command, timeout: Duration) -> Result<Vec<u8>, String> {
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = match tokio::time::timeout(timeout, c.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(format!("running git: {e}")),
        Err(_) => return Err("git timed out".into()),
    };
    if out.status.success() {
        return Ok(out.stdout);
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(format!(
        "git: {} ({})",
        err.trim().chars().take(300).collect::<String>(),
        out.status
    ))
}

impl Cache {
    pub fn new(dir: PathBuf, max_bytes: Option<u64>) -> Cache {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!(dir = %dir.display(), "fetch cache: {e}; fetches go upstream until it can be created");
        }
        Cache {
            dir,
            max_bytes,
            repos: Mutex::new(HashMap::new()),
            warned: AtomicBool::new(false),
            evicting: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Where the mirror of `owner/repo` lives (lowercased: GitHub's names are case-insensitive).
    pub fn mirror_path(&self, owner: &str, repo: &str) -> PathBuf {
        self.dir
            .join(owner.to_ascii_lowercase())
            .join(format!("{}.git", repo.to_ascii_lowercase()))
    }

    fn repo(&self, owner: &str, repo: &str) -> Arc<Repo> {
        let path = self.mirror_path(owner, repo);
        let key = format!("{owner}/{repo}").to_ascii_lowercase();
        self.repos
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| {
                Arc::new(Repo {
                    path,
                    refs: tokio::sync::Mutex::new(None),
                    active: AtomicUsize::new(0),
                    used: AtomicU64::new(0),
                })
            })
            .clone()
    }

    /// Serves a `git-upload-pack` POST from the mirror, or hands back what it read of the body (`Err`) for the request to
    /// go upstream as usual, with the rest of the body after it.
    pub async fn serve(
        &self,
        state: &Arc<State>,
        r: &Route,
        token: &str,
        parts: &hyper::http::request::Parts,
        body: &mut Incoming,
        rid: &str,
    ) -> Result<Response<Body>, Bytes> {
        let started = Instant::now();
        let mut raw = BytesMut::new();
        loop {
            if raw.len() > MAX_BODY {
                return Err(self.fallback(state, r, rid, "request body too large", raw));
            }
            match body.frame().await {
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        raw.extend_from_slice(&d);
                    }
                }
                Some(Err(e)) => {
                    return Err(self.fallback(state, r, rid, &format!("reading: {e}"), raw));
                }
                None => break,
            }
        }
        let raw = raw.freeze();
        match self.local(state, r, token, parts, &raw).await {
            Ok((res, result)) => {
                state
                    .metrics
                    .inc("gitgate_cache_requests_total", &[("result", result)]);
                tracing::info!(request_id = rid, mode = r.mode.as_str(), owner = %r.owner, repo = %r.repo, path = %r.path, cache = result, ms = started.elapsed().as_millis() as u64, "git (fetch cache)");
                Ok(res)
            }
            // Not a fetch (v2 ls-refs and friends): upstream, fresh, and not a cache request at all.
            Err(None) => Err(raw),
            Err(Some(Fallback(why))) => Err(self.fallback(state, r, rid, &why, raw.into())),
        }
    }

    fn fallback(&self, state: &State, r: &Route, rid: &str, why: &str, raw: BytesMut) -> Bytes {
        state
            .metrics
            .inc("gitgate_cache_requests_total", &[("result", "fallback")]);
        if !self.warned.swap(true, Relaxed) {
            tracing::warn!(request_id = rid, owner = %r.owner, repo = %r.repo, "fetch cache: {why}; served upstream (further fallbacks log at debug)");
        } else {
            tracing::debug!(request_id = rid, owner = %r.owner, repo = %r.repo, "fetch cache: {why}; served upstream");
        }
        raw.freeze()
    }

    async fn local(
        &self,
        state: &Arc<State>,
        r: &Route,
        token: &str,
        parts: &hyper::http::request::Parts,
        raw: &Bytes,
    ) -> Result<(Response<Body>, &'static str), Option<Fallback>> {
        let gzip = match parts.headers.get(header::CONTENT_ENCODING) {
            None => false,
            Some(v) if v.as_bytes().eq_ignore_ascii_case(b"gzip") => true,
            Some(_) => return Err(Some(Fallback("unknown content-encoding".into()))),
        };
        let body: Bytes = if gzip {
            gunzip(raw)
                .ok_or_else(|| Some(Fallback("a gzipped body that does not inflate".into())))?
                .into()
        } else {
            raw.clone()
        };
        let (wants, want_refs) = match ask(&body) {
            Some(Ask::Fetch { wants, want_refs }) => (wants, want_refs),
            Some(Ask::Other) => return Err(None),
            None => {
                return Err(Some(Fallback(
                    "an upload-pack request it cannot read".into(),
                )));
            }
        };
        let ua = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .filter(|u| crate::proxy::is_git_ua(u))
            .unwrap_or(&state.cfg.user_agent)
            .to_string();
        let advertised = ls_refs(state, r, token, &ua).await.map_err(Some)?;
        // Only what the upstream just advertised is served: a deleted branch, or a commit only it reaches, goes upstream.
        if let Some(w) = wants.iter().find(|w| !advertised.has(w)) {
            return Err(Some(Fallback(format!(
                "want {w} is not a branch or tag the upstream advertises"
            ))));
        }
        if let Some(w) = want_refs.iter().find(|w| !advertised.tips.contains_key(*w)) {
            return Err(Some(Fallback(format!(
                "want-ref {w} is not a branch or tag the upstream advertises"
            ))));
        }
        let repo = self.repo(&r.owner, &r.repo);
        let result;
        let guard = {
            let mut refs = repo.refs.lock().await;
            if refs.is_none() {
                *refs = Some(self.open(&repo.path).await?);
            }
            if refs.as_ref() == Some(&advertised.tips) {
                result = "hit";
            } else {
                *refs = None;
                let started = Instant::now();
                let fetched = self.update(state, r, token, &repo.path).await;
                let ms = started.elapsed().as_millis() as u64;
                state
                    .metrics
                    .add("gitgate_cache_update_milliseconds_total", &[], ms);
                let ok = if fetched.is_ok() { "ok" } else { "failed" };
                state
                    .metrics
                    .inc("gitgate_cache_updates_total", &[("result", ok)]);
                fetched.map_err(|e| Some(Fallback(e)))?;
                let now = read_refs(&repo.path).await?;
                tracing::debug!(owner = %r.owner, repo = %r.repo, ms, "fetch cache: mirror updated");
                let same = now == advertised.tips;
                *refs = Some(now);
                if !same {
                    // The upstream moved while the mirror was updated: what it has now is not what was checked.
                    return Err(Some(Fallback(
                        "the upstream changed during the mirror update".into(),
                    )));
                }
                result = "updated";
                self.evict_soon(state);
            }
            repo.active.fetch_add(1, Relaxed);
            Active(repo.clone())
        };
        self.touch(&repo).await;
        let res = upload_pack(&repo.path, parts, body, guard)
            .await
            .map_err(|e| Some(Fallback(e)))?;
        Ok((res, result))
    }

    /// The mirror's refs, creating it (empty) if it is not there.
    async fn open(&self, path: &Path) -> Result<Refs, Fallback> {
        if !path.join("HEAD").exists() {
            tokio::fs::create_dir_all(path).await?;
            let mut c = git(&[]);
            c.args(["init", "-q", "--bare"]).arg(path);
            run(c, Duration::from_secs(60)).await?;
        }
        read_refs(path).await
    }

    /// Brings the mirror's branches and tags to the upstream's (`git fetch --prune`), with gitgate's fetch token.
    async fn update(
        &self,
        state: &State,
        r: &Route,
        token: &str,
        path: &Path,
    ) -> Result<(), String> {
        let auth = format!(
            "Authorization: Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"))
        );
        let mut c = git(&[
            ("http.extraHeader", &auth),
            ("credential.helper", ""),
            ("protocol.version", "2"),
            ("gc.autoDetach", "false"),
        ]);
        c.arg("--git-dir")
            .arg(path)
            .args([
                "fetch",
                "-q",
                "--prune",
                "--no-tags",
                "--no-write-fetch-head",
            ])
            .arg(format!("{}/{}/{}.git", state.cfg.upstream, r.owner, r.repo))
            .args(["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"]);
        run(c, state.cfg.upstream_timeout).await.map(|_| ())
    }

    async fn touch(&self, repo: &Repo) {
        let now = now_secs();
        if now.saturating_sub(repo.used.swap(now, Relaxed)) >= 60 {
            let _ = tokio::fs::write(repo.path.join("gitgate-used"), b"").await;
        }
    }

    /// With `GITGATE_CACHE_MAX_BYTES`, removes the least recently used mirrors until the cache fits (in the background,
    /// one pass at a time; a mirror in use or being updated is skipped).
    fn evict_soon(&self, state: &Arc<State>) {
        let Some(max) = self.max_bytes else { return };
        if self.evicting.swap(true, Relaxed) {
            return;
        }
        let dir = self.dir.clone();
        let flag = self.evicting.clone();
        let list: Vec<(PathBuf, Arc<Repo>)> = {
            // Every mirror on disk gets an entry, so a request for it waits for (or skips) its removal.
            let mirrors = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .flat_map(|o| std::fs::read_dir(o.path()).into_iter().flatten().flatten())
                .filter_map(|m| {
                    let p = m.path();
                    let owner = p.parent()?.file_name()?.to_str()?.to_string();
                    let repo = p.file_name()?.to_str()?.strip_suffix(".git")?.to_string();
                    Some((p, owner, repo))
                })
                .collect::<Vec<_>>();
            mirrors
                .into_iter()
                .map(|(p, o, r)| (p, self.repo(&o, &r)))
                .collect()
        };
        let state = state.clone();
        tokio::spawn(async move {
            let sized = tokio::task::spawn_blocking(move || {
                list.into_iter()
                    .map(|(p, r)| {
                        let used = std::fs::metadata(p.join("gitgate-used"))
                            .or_else(|_| std::fs::metadata(&p))
                            .and_then(|m| m.modified())
                            .unwrap_or(UNIX_EPOCH);
                        (du(&p), used, r)
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            let mut total: u64 = sized.iter().map(|(s, _, _)| s).sum();
            let mut sized = sized;
            sized.sort_by_key(|(_, used, _)| *used);
            for (size, _, repo) in sized {
                if total <= max {
                    break;
                }
                let Ok(mut refs) = repo.refs.try_lock() else {
                    continue;
                };
                if repo.active.load(Relaxed) > 0 {
                    continue;
                }
                *refs = None;
                match tokio::fs::remove_dir_all(&repo.path).await {
                    Ok(()) => {
                        total = total.saturating_sub(size);
                        state.metrics.inc("gitgate_cache_evictions_total", &[]);
                        tracing::info!(path = %repo.path.display(), bytes = size, "fetch cache: evicted");
                    }
                    Err(e) => {
                        tracing::warn!(path = %repo.path.display(), "fetch cache: evicting: {e}")
                    }
                }
            }
            flag.store(false, Relaxed);
        });
    }
}

/// The bytes under `p`.
fn du(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if !m.is_dir() {
        return m.len();
    }
    std::fs::read_dir(p)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| du(&e.path()))
        .sum()
}

async fn read_refs(path: &Path) -> Result<Refs, Fallback> {
    let mut c = git(&[]);
    c.arg("--git-dir").arg(path).args([
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/heads/",
        "refs/tags/",
    ]);
    let out = run(c, Duration::from_secs(60)).await?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(o, n)| (n.to_string(), o.to_string()))
        .collect())
}

/// Asks the upstream for the repository's branches and tags (protocol v2 `ls-refs`), with gitgate's fetch token.
async fn ls_refs(state: &State, r: &Route, token: &str, ua: &str) -> Result<Advertised, Fallback> {
    let mut body = vec![];
    for l in [&b"command=ls-refs\n"[..], b"object-format=sha1\n"] {
        body.extend(crate::pkt::pkt(l));
    }
    body.extend(b"0001");
    for l in [
        &b"peel\n"[..],
        b"ref-prefix refs/heads/\n",
        b"ref-prefix refs/tags/\n",
    ] {
        body.extend(crate::pkt::pkt(l));
    }
    body.extend(b"0000");
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/{}/{}.git/git-upload-pack",
            state.cfg.upstream, r.owner, r.repo
        ))
        .header(
            header::CONTENT_TYPE,
            "application/x-git-upload-pack-request",
        )
        .header(header::ACCEPT, "application/x-git-upload-pack-result")
        .header("git-protocol", "version=2")
        .header(header::USER_AGENT, ua)
        .header(header::AUTHORIZATION, format!("Basic {basic}"))
        .body(full(body))?;
    let res = tokio::time::timeout(Duration::from_secs(60), state.client.request(req))
        .await
        .map_err(|_| Fallback("ls-refs upstream timed out".into()))??;
    if res.status() != StatusCode::OK {
        return Err(Fallback(format!("ls-refs upstream: {}", res.status())));
    }
    let b = res.into_body().collect().await?.to_bytes();
    parse_ls_refs(&b).ok_or_else(|| Fallback("ls-refs upstream: an answer it cannot read".into()))
}

/// Runs `git upload-pack --stateless-rpc` on the mirror with `body` as its input, its output streamed to the caller.
async fn upload_pack(
    path: &Path,
    parts: &hyper::http::request::Parts,
    body: Bytes,
    guard: Active,
) -> Result<Response<Body>, String> {
    let protocol = parts
        .headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"=:._-".contains(&b))
        })
        .unwrap_or("");
    let mut c = git(&[
        ("uploadpack.allowFilter", "true"),
        ("uploadpack.allowRefInWant", "true"),
        ("uploadpack.allowAnySHA1InWant", "false"),
    ]);
    c.env("GIT_PROTOCOL", protocol)
        .args(["upload-pack", "--stateless-rpc"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c
        .spawn()
        .map_err(|e| format!("running git upload-pack: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    tokio::spawn(async move {
        let _ = stdin.write_all(&body).await;
    });
    let mut stderr = child.stderr.take().ok_or("no stderr")?;
    let errors = tokio::spawn(async move {
        let mut e = vec![];
        let _ = (&mut stderr).take(4096).read_to_end(&mut e).await;
        let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
        e
    });
    let stdout = child.stdout.take().ok_or("no stdout")?;
    struct Run {
        stdout: tokio::process::ChildStdout,
        child: tokio::process::Child,
        errors: tokio::task::JoinHandle<Vec<u8>>,
        _guard: Active,
    }
    let run = Run {
        stdout,
        child,
        errors,
        _guard: guard,
    };
    let s = stream::unfold(Some(run), |run| async move {
        let mut run = run?;
        let mut buf = BytesMut::with_capacity(64 << 10);
        match run.stdout.read_buf(&mut buf).await {
            Ok(n) if n > 0 => Some((Ok::<_, hyper::Error>(Frame::data(buf.freeze())), Some(run))),
            _ => {
                let status = run.child.wait().await;
                if !matches!(&status, Ok(s) if s.success()) {
                    let e = (&mut run.errors).await.unwrap_or_default();
                    tracing::warn!(
                        "fetch cache: git upload-pack: {} ({status:?})",
                        String::from_utf8_lossy(&e).trim()
                    );
                }
                None
            }
        }
    });
    let mut res = Response::new(StreamBody::new(s).boxed_unsync());
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-git-upload-pack-result".parse().unwrap(),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-cache".parse().unwrap());
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkt::pkt;
    use std::io::Write;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    fn body(lines: &[&str]) -> Vec<u8> {
        let mut v = vec![];
        for l in lines {
            match *l {
                "0000" | "0001" => v.extend(l.as_bytes()),
                l => v.extend(pkt(format!("{l}\n").as_bytes())),
            }
        }
        v
    }

    #[test]
    fn reads_what_a_request_asks_for() {
        let v0 = body(&[
            &format!("want {A} multi_ack_detailed side-band-64k ofs-delta"),
            &format!("want {B}"),
            "0000",
            &format!("have {B}"),
            "done",
        ]);
        assert_eq!(
            ask(&v0),
            Some(Ask::Fetch {
                wants: vec![A.into(), B.into()],
                want_refs: vec![]
            })
        );
        let v2 = body(&[
            "command=fetch",
            "agent=git/2.43.0",
            "0001",
            "thin-pack",
            &format!("want {A}"),
            "want-ref refs/heads/main",
            "done",
            "0000",
        ]);
        assert_eq!(
            ask(&v2),
            Some(Ask::Fetch {
                wants: vec![A.into()],
                want_refs: vec!["refs/heads/main".into()]
            })
        );
        let ls = body(&["command=ls-refs", "0001", "peel", "0000"]);
        assert_eq!(ask(&ls), Some(Ask::Other));
        assert_eq!(ask(b"0000"), None);
        assert_eq!(ask(b"zzzz"), None);
        assert_eq!(ask(&body(&["want nothex"])), None);
    }

    #[test]
    fn reads_ls_refs_and_keeps_branches_and_tags() {
        let ans = body(&[
            &format!("{A} refs/heads/main"),
            &format!("{B} refs/tags/v1 peeled:{A}"),
            &format!("{B} refs/pull/1/head"),
            "0000",
        ]);
        let a = parse_ls_refs(&ans).unwrap();
        assert_eq!(a.tips.len(), 2);
        assert!(a.has(A) && a.has(B));
        assert!(a.peeled.contains(A));
        assert!(!a.has("3333333333333333333333333333333333333333"));
    }

    #[test]
    fn inflates_gzip_bodies() {
        let raw = body(&[&format!("want {A}"), "0000", "done"]);
        let mut z = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        z.write_all(&raw).unwrap();
        let gz = z.finish().unwrap();
        assert_eq!(gunzip(&gz).unwrap(), raw);
        assert!(gunzip(b"not gzip").is_none());
    }
}
