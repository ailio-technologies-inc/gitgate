//! The pack content policy for unmanaged pushes: opt-in (`GITGATE_CONTENT_POLICY=true`), and the one place gitgate reads
//! a push's pack instead of streaming it.
//!
//! With it on, an unmanaged push that passed the command rules is spooled to a temporary file (at most
//! `GITGATE_SPOOL_MAX_BYTES`) while a bare mirror of the repository is fetched from the upstream with gitgate's fetch
//! token. The pack is then indexed with `git index-pack --stdin --fix-thin` into a quarantine object directory that borrows
//! the mirror's objects (so a thin pack's bases and the new commits' parents are found), and for every ref the push
//! updates, gitgate lists the commits that are new to the upstream and checks what they change: denied paths, the paths
//! agents may touch, a required trailer, and blob sizes. A push that passes is streamed upstream from the file (the bytes
//! of its command section, then the pack); one that does not is refused with git's per-ref report. The file and the
//! quarantine are removed when the request is done.
//!
//! Every check runs the `git` binary (it must be on `PATH`), with no system or global git configuration, under a time
//! limit, and fails closed: a push the policy could not check is refused, saying why.

use crate::{
    config,
    metrics::Metrics,
    pkt::{self, Command, Refusal, Rule},
    proxy::State,
    upstream::{Purpose, Want},
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use futures_util::{StreamExt, stream, stream::BoxStream};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command as Process,
};

/// The start of a push body to send upstream in place of the bytes gitgate read: the command section, then the spooled
/// pack. The proxy chains whatever is left of the request body after it (nothing, unless the push was too large to spool in
/// report-only mode).
pub type Prefix = BoxStream<'static, Result<Frame<Bytes>, hyper::Error>>;

/// A trailer every new commit must carry: a key (matched without regard to case, as git does) and optionally a value glob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trailer {
    pub key: String,
    pub value: Option<String>,
}

impl Trailer {
    /// `Co-authored-by`, or `Co-authored-by: Claude*`.
    pub fn parse(s: &str) -> Option<Trailer> {
        let (key, value) = match s.split_once(':') {
            Some((k, v)) => (k.trim(), Some(v.trim()).filter(|v| !v.is_empty())),
            None => (s.trim(), None),
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        Some(Trailer {
            key: key.to_string(),
            value: value.map(String::from),
        })
    }

    /// Whether one `Key: value` trailer line is this trailer.
    pub fn matches(&self, line: &str) -> bool {
        let Some((k, v)) = line.split_once(':') else {
            return false;
        };
        k.trim().eq_ignore_ascii_case(&self.key)
            && self.value.as_ref().is_none_or(|g| pkt::glob(g, v.trim()))
    }

    fn describe(&self) -> String {
        match &self.value {
            Some(g) => format!("{} trailer matching {g}", self.key),
            None => format!("{} trailer", self.key),
        }
    }

    fn example(&self) -> String {
        let v = self.value.as_deref().unwrap_or("...").replace('*', "...");
        format!("{}: {v}", self.key)
    }
}

/// What the content policy checks, and where it works.
#[derive(Debug, Clone)]
pub struct ContentPolicy {
    /// Paths (globs; `*` matches any run of characters, `/` included) no new commit may add, change or delete.
    pub deny_paths: Vec<String>,
    /// If not empty, the only paths new commits may add, change or delete.
    pub allow_paths: Vec<String>,
    /// A trailer every new commit must carry.
    pub require_trailer: Option<Trailer>,
    /// The largest blob a push may add.
    pub max_blob_bytes: Option<u64>,
    /// Where packs are spooled and quarantines made.
    pub spool_dir: PathBuf,
    /// The largest pack that is spooled and checked; a larger push is refused.
    pub spool_max_bytes: u64,
    /// Where the bare mirrors live, as `<owner>/<repo>.git` (lower case).
    pub mirror_dir: PathBuf,
    /// How long the mirror fetch, and separately the checks, may take.
    pub timeout: Duration,
    /// The most new commits one ref of a push may bring.
    pub max_commits: usize,
}

/// The paths denied when the policy is on and `GITGATE_CONTENT_DENY_PATHS` is not set.
pub const DEFAULT_DENY: [&str; 2] = [".github/workflows/*", ".github/actions/*"];

impl ContentPolicy {
    /// The documented defaults, with mirrors under `mirror_dir` (for tests and embedding).
    pub fn new(mirror_dir: impl Into<PathBuf>) -> ContentPolicy {
        ContentPolicy {
            deny_paths: DEFAULT_DENY.map(String::from).to_vec(),
            allow_paths: vec![],
            require_trailer: None,
            max_blob_bytes: None,
            spool_dir: std::env::temp_dir(),
            spool_max_bytes: 1 << 30,
            mirror_dir: mirror_dir.into(),
            timeout: Duration::from_secs(120),
            max_commits: 10_000,
        }
    }

    /// The policy from the environment, or None when `GITGATE_CONTENT_POLICY` is off.
    pub fn from_env(state_dir: Option<&Path>) -> Result<Option<ContentPolicy>> {
        if !config::flag("GITGATE_CONTENT_POLICY", false)? {
            return Ok(None);
        }
        let mirror_dir = match (
            config::var("GITGATE_CONTENT_MIRROR_DIR"),
            config::var("GITGATE_CACHE_DIR"),
            state_dir,
        ) {
            (Some(d), _, _) | (None, Some(d), _) => PathBuf::from(d),
            (None, None, Some(s)) => s.join("mirrors"),
            (None, None, None) => bail!(
                "GITGATE_CONTENT_POLICY needs a place for its repository mirrors: set GITGATE_CONTENT_MIRROR_DIR, \
                 GITGATE_CACHE_DIR or GITGATE_STATE_DIR"
            ),
        };
        let mut p = ContentPolicy::new(mirror_dir);
        // Set but empty: no denied paths.
        if std::env::var_os("GITGATE_CONTENT_DENY_PATHS").is_some() {
            p.deny_paths = config::list("GITGATE_CONTENT_DENY_PATHS");
        }
        p.allow_paths = config::list("GITGATE_CONTENT_ALLOW_PATHS");
        p.require_trailer = match config::var("GITGATE_CONTENT_REQUIRE_TRAILER") {
            Some(t) => Some(Trailer::parse(&t).with_context(|| {
                format!("GITGATE_CONTENT_REQUIRE_TRAILER={t}: a trailer key such as Signed-off-by, optionally Key: value-glob")
            })?),
            None => None,
        };
        p.max_blob_bytes = match config::var("GITGATE_CONTENT_MAX_BLOB_BYTES") {
            Some(_) => Some(config::num("GITGATE_CONTENT_MAX_BLOB_BYTES", 0)?),
            None => None,
        };
        if let Some(d) = config::var("GITGATE_SPOOL_DIR") {
            p.spool_dir = d.into();
        }
        p.spool_max_bytes = config::num("GITGATE_SPOOL_MAX_BYTES", p.spool_max_bytes)?;
        p.timeout = Duration::from_secs(config::num("GITGATE_CONTENT_CHECK_TIMEOUT_SECS", 120)?);
        p.max_commits = config::num("GITGATE_CONTENT_MAX_COMMITS", p.max_commits)?;
        Ok(Some(p))
    }
}

/// What the content check decided for a push.
#[derive(Default)]
pub struct Outcome {
    /// Refs refused (the push is then refused whole).
    pub refused: Vec<Refusal>,
    /// Refs the policy would refuse, in report-only mode.
    pub evaluated: Vec<Refusal>,
    /// The start of the body to send upstream, and its length, when the check read the body.
    pub body: Option<(Prefix, u64)>,
}

/// What became of the checks.
enum Verdict {
    Pass,
    /// What the new commits do that the policy refuses.
    Found(Vec<Refusal>),
    /// Every ref refused for one reason; the metric's result.
    Every(&'static str, String),
}

pub struct Checker {
    policy: ContentPolicy,
    /// One lock per mirror, held while it is created and fetched.
    locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// The environment a check's git sees, besides `PATH`: what reaching an HTTPS upstream through a proxy may need.
const PASS_ENV: [&str; 12] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// A git command on the repository `dir`, with no system or global configuration, never prompting. With a quarantine,
/// new objects go there and the repository's own are borrowed (what `git receive-pack` itself does).
fn git(dir: &Path, quarantine: Option<&Path>) -> Process {
    let mut c = Process::new("git");
    c.env_clear();
    for k in PASS_ENV {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("GIT_DIR", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C");
    if let Some(q) = quarantine {
        c.env("GIT_OBJECT_DIRECTORY", q)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", dir.join("objects"));
    }
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    c
}

enum Input {
    None,
    Bytes(Vec<u8>),
    File(std::fs::File),
}

/// Runs a git command to its end; its standard output, or an error carrying its first line of standard error.
async fn run(mut c: Process, args: &[&str], input: Input) -> Result<Vec<u8>> {
    c.args(args);
    let data = match input {
        Input::None => None,
        Input::Bytes(b) => {
            c.stdin(Stdio::piped());
            Some(b)
        }
        Input::File(f) => {
            c.stdin(Stdio::from(f));
            None
        }
    };
    let what = args
        .iter()
        .find(|a| !a.starts_with('-') && !a.contains('='))
        .copied()
        .unwrap_or("git");
    let mut child = c
        .spawn()
        .with_context(|| format!("running git {what} (is git on PATH?)"))?;
    if let Some(data) = data
        && let Some(mut stdin) = child.stdin.take()
    {
        tokio::spawn(async move {
            let _ = stdin.write_all(&data).await;
        });
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "git {what}: {}",
            err.lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("failed")
        );
    }
    Ok(out.stdout)
}

/// One line per item, each ending in a newline (git ignores a last line without one).
fn feed<S: AsRef<str>>(items: &[S]) -> Input {
    let mut b = Vec::new();
    for i in items {
        b.extend_from_slice(i.as_ref().as_bytes());
        b.push(b'\n');
    }
    Input::Bytes(b)
}

fn short(oid: &str) -> &str {
    &oid[..oid.len().min(7)]
}

/// The spooled pack, removed when this is dropped.
struct Spool {
    file: tempfile::NamedTempFile,
    len: u64,
}

enum Spooled {
    Whole(Spool),
    /// Over the cap. In report-only mode the spool so far is kept, and the rest of the body is still to be read.
    TooLarge(Option<Spool>),
    Failed(String),
}

impl Checker {
    /// Checks that git runs and the directories can be made, and registers the metrics.
    pub fn new(policy: ContentPolicy, metrics: &Metrics) -> Result<Checker> {
        let v = std::process::Command::new("git")
            .arg("--version")
            .output()
            .context("GITGATE_CONTENT_POLICY needs the git binary on PATH")?;
        if !v.status.success() {
            bail!("GITGATE_CONTENT_POLICY needs the git binary on PATH: git --version failed");
        }
        for d in [&policy.spool_dir, &policy.mirror_dir] {
            std::fs::create_dir_all(d)
                .with_context(|| format!("content policy: {}", d.display()))?;
        }
        let mut policy = policy;
        // git is handed these paths in its environment, from other working directories.
        policy.mirror_dir = std::path::absolute(&policy.mirror_dir)?;
        policy.spool_dir = std::path::absolute(&policy.spool_dir)?;
        metrics.help(
            "gitgate_content_checks_total",
            "Pack content checks of unmanaged pushes, by result: passed, refused, evaluated (report-only), too_large, unsupported, failed.",
        );
        metrics.help(
            "gitgate_content_check_milliseconds_total",
            "Time spent in pack content checks (spooling, mirror fetch and checks); divide by gitgate_content_checks_total.",
        );
        for r in [
            "passed",
            "refused",
            "evaluated",
            "too_large",
            "unsupported",
            "failed",
        ] {
            metrics.add("gitgate_content_checks_total", &[("result", r)], 0);
        }
        metrics.add("gitgate_content_check_milliseconds_total", &[], 0);
        Ok(Checker {
            policy,
            locks: Default::default(),
        })
    }

    pub fn policy(&self) -> &ContentPolicy {
        &self.policy
    }

    /// Checks an unmanaged push whose commands passed: `head` is what the proxy read of the body (the command section and
    /// maybe the start of the pack), `body` the rest. With `enforce` off (report-only), nothing is refused.
    #[allow(clippy::too_many_arguments)]
    pub async fn check(
        &self,
        state: &State,
        owner: &str,
        repo: &str,
        commands: &[Command],
        head: &[u8],
        body: &mut Incoming,
        enforce: bool,
        rid: &str,
    ) -> Outcome {
        let todo: Vec<&Command> = commands.iter().filter(|c| !c.is_delete()).collect();
        if todo.is_empty() {
            return Outcome::default();
        }
        let started = Instant::now();
        let end = match pkt::read_commands(head) {
            pkt::Commands::Complete { end, .. } => end,
            _ => head.len(),
        };
        let (verdict, spool) = if commands
            .iter()
            .any(|c| c.old.len() == 64 || c.new.len() == 64)
        {
            (
                Verdict::Every(
                    "unsupported",
                    "unmanaged: the content check does not support SHA-256 repositories yet; ask an operator".into(),
                ),
                None,
            )
        } else {
            self.run(state, owner, repo, &todo, &head[end..], body, enforce)
                .await
        };
        let (result, found) = match verdict {
            Verdict::Pass => ("passed", vec![]),
            Verdict::Found(f) => (if enforce { "refused" } else { "evaluated" }, f),
            Verdict::Every(result, why) => (
                result,
                todo.iter()
                    .map(|c| Refusal {
                        reference: c.reference.clone(),
                        why: why.clone(),
                        rule: Rule::Content,
                    })
                    .collect(),
            ),
        };
        let ms = started.elapsed().as_millis() as u64;
        let m = &state.metrics;
        m.inc("gitgate_content_checks_total", &[("result", result)]);
        m.add("gitgate_content_check_milliseconds_total", &[], ms);
        tracing::info!(
            request_id = rid,
            owner,
            repo,
            result,
            ms,
            problems = found.len(),
            "content check"
        );
        let mut out = Outcome::default();
        if enforce && !found.is_empty() {
            out.refused = found;
            return out;
        }
        for f in &found {
            m.inc("gitgate_policy_evaluated_total", &[("rule", "content")]);
            tracing::info!(request_id = rid, owner, repo, reference = %f.reference, rule = "content", "report-only: would refuse: {}", f.why);
        }
        out.evaluated = found;
        if let Some(s) = spool {
            let len = end as u64 + s.len;
            out.body = Some((prefix(Bytes::copy_from_slice(&head[..end]), s), len));
        }
        out
    }

    /// Spools the pack while the mirror is fetched, then checks. The spool is returned to be streamed upstream.
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        state: &State,
        owner: &str,
        repo: &str,
        todo: &[&Command],
        pack_start: &[u8],
        body: &mut Incoming,
        enforce: bool,
    ) -> (Verdict, Option<Spool>) {
        let (spooled, mirror) = tokio::join!(
            self.spool(pack_start, body, enforce),
            tokio::time::timeout(self.policy.timeout, self.mirror(state, owner, repo)),
        );
        let spool = match spooled {
            Spooled::Whole(s) => s,
            Spooled::TooLarge(s) => {
                let why = format!(
                    "unmanaged: the push is over the {} bytes the content check reads; push fewer or smaller commits at a time, or ask an operator",
                    self.policy.spool_max_bytes
                );
                return (Verdict::Every("too_large", why), s);
            }
            Spooled::Failed(why) => {
                tracing::warn!(owner, repo, "content check: spooling the push: {why}");
                return (unchecked("the push could not be read whole"), None);
            }
        };
        let mirror = match mirror {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => {
                tracing::warn!(owner, repo, "content check: mirror: {e:#}");
                return (
                    unchecked("gitgate could not update its copy of the repository"),
                    Some(spool),
                );
            }
            Err(_) => {
                tracing::warn!(owner, repo, "content check: mirror fetch timed out");
                return (
                    unchecked("updating gitgate's copy of the repository timed out"),
                    Some(spool),
                );
            }
        };
        let verdict =
            match tokio::time::timeout(self.policy.timeout, self.examine(&mirror, &spool, todo))
                .await
            {
                Ok(Ok(found)) if found.is_empty() => Verdict::Pass,
                Ok(Ok(found)) => Verdict::Found(found),
                Ok(Err(e)) => {
                    tracing::warn!(owner, repo, "content check: {e:#}");
                    unchecked("git could not read the pack")
                }
                Err(_) => unchecked(&format!(
                    "it took longer than {} s",
                    self.policy.timeout.as_secs()
                )),
            };
        (verdict, Some(spool))
    }

    /// Writes the pack (the bytes already read, then the rest of the body) to a temporary file, up to the cap.
    async fn spool(&self, pack_start: &[u8], body: &mut Incoming, enforce: bool) -> Spooled {
        let file = match tempfile::Builder::new()
            .prefix("gitgate-spool-")
            .tempfile_in(&self.policy.spool_dir)
        {
            Ok(f) => f,
            Err(e) => return Spooled::Failed(format!("{}: {e}", self.policy.spool_dir.display())),
        };
        let mut w = match file.reopen() {
            Ok(f) => tokio::fs::File::from_std(f),
            Err(e) => return Spooled::Failed(e.to_string()),
        };
        let mut spool = Spool { file, len: 0 };
        let mut chunk = Bytes::copy_from_slice(pack_start);
        loop {
            if !chunk.is_empty() {
                if let Err(e) = w.write_all(&chunk).await {
                    return Spooled::Failed(e.to_string());
                }
                spool.len += chunk.len() as u64;
                if spool.len > self.policy.spool_max_bytes {
                    if let Err(e) = w.flush().await {
                        return Spooled::Failed(e.to_string());
                    }
                    if !enforce {
                        return Spooled::TooLarge(Some(spool));
                    }
                    drop(spool);
                    // Read the rest (keeping none of it), so the pusher reads the refusal rather than a broken pipe.
                    let _ = tokio::time::timeout(self.policy.timeout, async {
                        while let Some(Ok(_)) = body.frame().await {}
                    })
                    .await;
                    return Spooled::TooLarge(None);
                }
            }
            chunk = match body.frame().await {
                Some(Ok(f)) => f.into_data().unwrap_or_default(),
                Some(Err(e)) => return Spooled::Failed(e.to_string()),
                None => break,
            };
        }
        if let Err(e) = w.flush().await {
            return Spooled::Failed(e.to_string());
        }
        Spooled::Whole(spool)
    }

    /// The repository's bare mirror, created if need be and fetched from the upstream with gitgate's fetch token (in git's
    /// environment, never in a URL or the mirror's configuration).
    async fn mirror(&self, state: &State, owner: &str, repo: &str) -> Result<PathBuf> {
        let (o, r) = (owner.to_ascii_lowercase(), repo.to_ascii_lowercase());
        let dir = self.policy.mirror_dir.join(&o).join(format!("{r}.git"));
        let lock = self
            .locks
            .lock()
            .unwrap()
            .entry(format!("{o}/{r}"))
            .or_default()
            .clone();
        let _held = lock.lock().await;
        if !dir.join("objects").is_dir() {
            tokio::fs::create_dir_all(&dir).await?;
            run(git(&dir, None), &["init", "-q", "--bare"], Input::None).await?;
        }
        let token = state
            .tokens
            .token(
                &state.api,
                &Want {
                    owner,
                    repo: Some(repo),
                    purpose: Purpose::Fetch,
                },
                false,
            )
            .await?;
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{}", token.value));
        let url = format!("{}/{owner}/{repo}.git", state.cfg.upstream);
        let args = [
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-c",
            "credential.helper=",
            "fetch",
            "--quiet",
            "--prune",
            "--no-tags",
            &url,
            "+refs/heads/*:refs/heads/*",
            "+refs/tags/*:refs/tags/*",
        ];
        let mut last = None;
        // A fetch running at the same moment (another gitgate task on a shared cache) can hold a ref lock: try twice.
        for attempt in 0..2 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let mut c = git(&dir, None);
            c.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "http.extraHeader")
                .env(
                    "GIT_CONFIG_VALUE_0",
                    format!("Authorization: Basic {basic}"),
                );
            match run(c, &args, Input::None).await {
                Ok(_) => return Ok(dir),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap())
    }

    /// Indexes the pack in a quarantine and checks what each ref's new commits do.
    async fn examine(
        &self,
        mirror: &Path,
        spool: &Spool,
        todo: &[&Command],
    ) -> Result<Vec<Refusal>> {
        let p = &self.policy;
        let q = tempfile::Builder::new()
            .prefix("gitgate-quarantine-")
            .tempdir_in(&p.spool_dir)?;
        tokio::fs::create_dir_all(q.path().join("pack")).await?;
        let qp = q.path();
        if spool.len > 0 {
            let max = format!("--max-input-size={}", p.spool_max_bytes.max(1));
            run(
                git(mirror, Some(qp)),
                &["index-pack", "--stdin", "--fix-thin", &max],
                Input::File(spool.file.reopen()?),
            )
            .await?;
        }
        // Which of the named objects exist: an old value the mirror lacks is left out of the exclusions.
        let mut named: Vec<&str> = vec![];
        for c in todo {
            named.push(&c.new);
            if !c.old.bytes().all(|b| b == b'0') {
                named.push(&c.old);
            }
        }
        let present: HashSet<String> = lines(
            &run(
                git(mirror, Some(qp)),
                &["cat-file", "--batch-check=%(objectname) %(objecttype)"],
                feed(&named),
            )
            .await?,
        )
        .filter(|l| !l.ends_with(" missing"))
        .filter_map(|l| l.split(' ').next().map(String::from))
        .collect();
        let olds: Vec<&str> = todo
            .iter()
            .map(|c| c.old.as_str())
            .filter(|o| present.contains(*o))
            .collect();

        let mut found = vec![];
        let mut per_ref: Vec<(&Command, Vec<String>)> = vec![];
        let mut all: Vec<String> = vec![];
        let mut seen: HashSet<String> = HashSet::new();
        for c in todo {
            if !present.contains(&c.new) {
                found.push(refusal(
                    c,
                    format!(
                        "unmanaged: the push does not carry {}, so its content cannot be checked; push again",
                        short(&c.new)
                    ),
                ));
                continue;
            }
            let max = format!("--max-count={}", p.max_commits + 1);
            let mut args = vec!["rev-list", &max, &c.new, "--not", "--all"];
            args.extend(olds.iter().copied());
            let commits: Vec<String> =
                lines(&run(git(mirror, Some(qp)), &args, Input::None).await?)
                    .map(String::from)
                    .collect();
            if commits.len() > p.max_commits {
                found.push(refusal(
                    c,
                    format!(
                        "unmanaged: more than {} new commits to check; push them in smaller steps",
                        p.max_commits
                    ),
                ));
                continue;
            }
            for k in &commits {
                if seen.insert(k.clone()) {
                    all.push(k.clone());
                }
            }
            per_ref.push((c, commits));
        }

        let paths = if (!p.deny_paths.is_empty() || !p.allow_paths.is_empty()) && !all.is_empty() {
            changed_paths(mirror, qp, &all).await?
        } else {
            HashMap::new()
        };
        let trailers = match &p.require_trailer {
            Some(_) if !all.is_empty() => trailers(mirror, qp, &all).await?,
            _ => HashMap::new(),
        };
        for (c, commits) in &per_ref {
            let mut problems: Vec<String> = vec![];
            for (i, k) in commits.iter().enumerate() {
                for path in paths.get(k).into_iter().flatten() {
                    if let Some(g) = p.deny_paths.iter().find(|g| pkt::glob(g, path)) {
                        problems.push(format!(
                            "unmanaged: commit {} changes {path}; agents may not change {g}: drop that change and push again",
                            short(k)
                        ));
                    } else if !p.allow_paths.is_empty()
                        && !p.allow_paths.iter().any(|g| pkt::glob(g, path))
                    {
                        problems.push(format!(
                            "unmanaged: commit {} changes {path}, outside the paths agents may change ({}): drop that change and push again",
                            short(k),
                            p.allow_paths.join(", ")
                        ));
                    }
                }
                if let Some(t) = &p.require_trailer
                    && !trailers
                        .get(k)
                        .is_some_and(|ls| ls.iter().any(|l| t.matches(l)))
                {
                    let how = if i == 0 {
                        format!(
                            "amend it with `git commit --amend --trailer '{}'`",
                            t.example()
                        )
                    } else {
                        format!(
                            "add it with `git rebase --exec \"git commit --amend --no-edit --trailer '{}'\" <base>`",
                            t.example()
                        )
                    };
                    problems.push(format!(
                        "unmanaged: commit {} has no {}; {how} and push again",
                        short(k),
                        t.describe()
                    ));
                }
            }
            if let Some(max) = p.max_blob_bytes
                && !commits.is_empty()
            {
                problems.extend(large_blobs(mirror, qp, c, &olds, max).await?);
            }
            if let Some(first) = problems.first() {
                let why = match problems.len() {
                    1 => first.clone(),
                    n => format!("{first} (and {} more)", n - 1),
                };
                found.push(refusal(c, why));
            }
        }
        Ok(found)
    }
}

fn unchecked(why: &str) -> Verdict {
    Verdict::Every(
        "failed",
        format!(
            "unmanaged: the content check could not run ({why}); try again shortly, or ask an operator"
        ),
    )
}

fn refusal(c: &Command, why: String) -> Refusal {
    Refusal {
        reference: c.reference.clone(),
        why,
        rule: Rule::Content,
    }
}

fn lines(out: &[u8]) -> impl Iterator<Item = &str> {
    std::str::from_utf8(out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
}

/// The paths each commit adds, changes or deletes. A commit with one parent is compared with it, a root commit with the
/// empty tree; a merge counts only the paths whose merged version differs from every parent (git's combined diff), so a
/// merge that takes a version some parent already has adds nothing of its own.
async fn changed_paths(
    mirror: &Path,
    q: &Path,
    commits: &[String],
) -> Result<HashMap<String, Vec<String>>> {
    let out = run(
        git(mirror, Some(q)),
        &[
            "diff-tree",
            "--stdin",
            "-r",
            "-c",
            "--root",
            "--no-renames",
            "--name-only",
            "-z",
        ],
        feed(commits),
    )
    .await?;
    // Each commit's paths follow its id, in input order (a commit that changes nothing may print no id at all).
    let index: HashMap<&str, usize> = commits
        .iter()
        .enumerate()
        .map(|(i, c)| (c.as_str(), i))
        .collect();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut at: Option<usize> = None;
    for tok in out.split(|b| *b == 0).filter(|t| !t.is_empty()) {
        let s = String::from_utf8_lossy(tok);
        if let Some(&i) = index.get(s.trim_end_matches('\n'))
            && at.is_none_or(|a| i > a)
        {
            at = Some(i);
            continue;
        }
        match at {
            Some(i) => map
                .entry(commits[i].clone())
                .or_default()
                .push(s.into_owned()),
            None => bail!("git diff-tree: a path before any commit"),
        }
    }
    Ok(map)
}

/// The trailers (`Key: value`, unfolded) of each commit.
async fn trailers(
    mirror: &Path,
    q: &Path,
    commits: &[String],
) -> Result<HashMap<String, Vec<String>>> {
    let out = run(
        git(mirror, Some(q)),
        &[
            "log",
            "--no-walk=unsorted",
            "--stdin",
            "--format=%H%x1f%(trailers:only,unfold,separator=%x1f)%x1e",
        ],
        feed(commits),
    )
    .await?;
    let text = String::from_utf8_lossy(&out);
    let mut map = HashMap::new();
    for rec in text.split('\x1e') {
        let mut parts = rec.trim_start_matches('\n').split('\x1f');
        let Some(id) = parts.next().filter(|i| !i.is_empty()) else {
            continue;
        };
        map.insert(
            id.to_string(),
            parts
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
        );
    }
    Ok(map)
}

/// The blobs new to the upstream on this ref that are over `max` bytes, as problems.
async fn large_blobs(
    mirror: &Path,
    q: &Path,
    c: &Command,
    olds: &[&str],
    max: u64,
) -> Result<Vec<String>> {
    let mut args = vec!["rev-list", "--objects", &c.new, "--not", "--all"];
    args.extend(olds.iter().copied());
    let listed = run(git(mirror, Some(q)), &args, Input::None).await?;
    // `<oid>` for a commit, `<oid> <path>` for a tree or blob.
    let names: HashMap<&str, &str> = lines(&listed)
        .map(|l| l.split_once(' ').unwrap_or((l, "")))
        .collect();
    let oids: Vec<&str> = names.keys().copied().collect();
    let sizes = run(
        git(mirror, Some(q)),
        &[
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ],
        feed(&oids),
    )
    .await?;
    let big: Vec<(String, u64)> = lines(&sizes)
        .filter_map(|l| {
            let mut f = l.split(' ');
            match (
                f.next(),
                f.next(),
                f.next().and_then(|n| n.parse::<u64>().ok()),
            ) {
                (Some(oid), Some("blob"), Some(n)) if n > max => Some((oid.to_string(), n)),
                _ => None,
            }
        })
        .collect();
    Ok(big
        .iter()
        .map(|(oid, n)| {
            let path = names
                .get(oid.as_str())
                .copied()
                .filter(|p| !p.is_empty())
                .unwrap_or(oid.as_str());
            format!(
                "unmanaged: {path} is {n} bytes, over the {max}-byte limit for one file; drop it from the commits and push again"
            )
        })
        .collect())
}

/// The body to send upstream: the command section, then the spooled pack, read from the file as it is sent. The file
/// goes when the stream does.
fn prefix(commands: Bytes, spool: Spool) -> Prefix {
    let first = stream::once(async move { Ok(Frame::data(commands)) });
    let rest = stream::unfold(Some((None::<tokio::fs::File>, spool)), |st| async move {
        let (file, spool) = st?;
        let mut file = match file {
            Some(f) => f,
            None => match spool.file.reopen() {
                Ok(f) => tokio::fs::File::from_std(f),
                Err(e) => {
                    tracing::error!("content check: reopening the spooled push: {e}");
                    return None;
                }
            },
        };
        let mut buf = vec![0u8; 64 * 1024];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(Frame::data(Bytes::from(buf))), Some((Some(file), spool))))
            }
            Err(e) => {
                // The body's error type is hyper's, which cannot be made here: end it short, so the upstream
                // refuses the incomplete pack.
                tracing::error!("content check: reading the spooled push: {e}");
                None
            }
        }
    });
    first.chain(rest).boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailers_parse_and_match() {
        let t = Trailer::parse("Co-authored-by").unwrap();
        assert!(t.matches("co-authored-by: Claude <noreply@anthropic.com>"));
        assert!(!t.matches("Signed-off-by: x"));
        let t = Trailer::parse("Co-authored-by: Claude*").unwrap();
        assert!(t.matches("Co-authored-by: Claude Opus <c@x>"));
        assert!(!t.matches("Co-authored-by: Someone <s@x>"));
        assert_eq!(t.example(), "Co-authored-by: Claude...");
        for bad in ["", ": x", "has space", "a/b"] {
            assert!(Trailer::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn default_deny_paths_cover_workflows_and_actions() {
        let p = ContentPolicy::new("/x");
        let denied = |path: &str| p.deny_paths.iter().any(|g| pkt::glob(g, path));
        assert!(denied(".github/workflows/ci.yml"));
        assert!(denied(".github/actions/setup/action.yml"));
        assert!(!denied(".github/CODEOWNERS"));
        assert!(!denied("src/workflows/x.rs"));
    }
}
