//! gitgate as it runs, with real git: a local `git http-backend` stands in for GitHub (and a stand-in API names the default
//! branch). The stand-in refuses anything without gitgate's token, so every push that lands went through gitgate.

use base64::Engine;
use bytes::Bytes;
use gitgate::{
    callers::from_mode_settings,
    config::{Config, Credential, Mode},
    pkt::Policy,
    proxy::State,
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command};

const TOKEN: &str = "upstream-token";
const OWNER: &str = "acme";

/// The stand-in GitHub: git over `git http-backend`, and the few API calls gitgate makes.
struct Stand {
    root: std::path::PathBuf,
    /// Tokens the stand-in App minted: the token, when, and the mint request's body.
    minted: Mutex<Vec<(String, Instant, serde_json::Value)>>,
    /// For how long a just-minted token is refused (GitHub's fresh-token lag).
    lag: Duration,
}

impl Stand {
    fn token_ok(&self, t: &str) -> Option<bool> {
        if t == TOKEN {
            return Some(true);
        }
        let minted = self.minted.lock().unwrap();
        let (_, at, _) = minted.iter().find(|(m, _, _)| m == t)?;
        Some(at.elapsed() >= self.lag)
    }
}

fn reply(status: u16, body: impl Into<Bytes>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    Ok(Response::builder()
        .status(status)
        .body(Full::new(body.into()))
        .unwrap())
}

async fn upstream(
    req: Request<Incoming>,
    stand: Arc<Stand>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let path = req.uri().path().to_string();
    let presented = if let Some(b) = auth.strip_prefix("Basic ") {
        let raw = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(b)
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        raw.strip_prefix("x-access-token:")
            .unwrap_or("")
            .to_string()
    } else {
        auth.strip_prefix("Bearer ").unwrap_or("").to_string()
    };
    // The App's own calls are signed with a JWT (three dot-separated parts).
    if presented.split('.').count() == 3 {
        if path == format!("/orgs/{OWNER}/installation") {
            return reply(200, r#"{"id":1}"#);
        }
        if path == "/app/installations/1/access_tokens" {
            let body: serde_json::Value =
                serde_json::from_slice(&req.into_body().collect().await?.to_bytes())
                    .unwrap_or_default();
            let mut minted = stand.minted.lock().unwrap();
            let t = format!("minted-{}", minted.len());
            minted.push((t.clone(), Instant::now(), body));
            return reply(201, format!(r#"{{"token":"{t}"}}"#));
        }
        return reply(401, "");
    }
    match stand.token_ok(&presented) {
        None => return reply(401, ""),
        // GitHub says "Repository not found" for a token it has not caught up with.
        Some(false) => return reply(404, "Repository not found."),
        Some(true) => {}
    }
    if path.starts_with("/repos/") {
        return reply(200, r#"{"default_branch":"trunk"}"#);
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().to_string();
    let ctype = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let proto = req
        .headers()
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = req.into_body().collect().await?.to_bytes();
    let mut child = Command::new("git")
        .arg("http-backend")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("GIT_PROJECT_ROOT", stand.root.as_path())
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REMOTE_USER", "gitgate")
        .env("PATH_INFO", &path)
        .env("QUERY_STRING", &query)
        .env("REQUEST_METHOD", &method)
        .env("CONTENT_TYPE", &ctype)
        .env("CONTENT_LENGTH", body.len().to_string())
        .env("GIT_PROTOCOL", &proto)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    tokio::spawn(async move {
        let _ = stdin.write_all(&body).await;
    });
    let out = child.wait_with_output().await.unwrap().stdout;
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let mut res = Response::builder();
    for line in String::from_utf8_lossy(&out[..split]).split("\r\n") {
        let (k, v) = line.split_once(": ").unwrap();
        if k.eq_ignore_ascii_case("status") {
            res = res.status(v[..3].parse::<u16>().unwrap());
        } else {
            res = res.header(k, v);
        }
    }
    Ok(res
        .body(Full::new(Bytes::copy_from_slice(&out[split + 4..])))
        .unwrap())
}

fn base64_encode(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

async fn listen<F, Fut>(f: F) -> u16
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, hyper::Error>> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let f = f.clone();
            tokio::spawn(async move {
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), hyper::service::service_fn(f))
                    .await;
            });
        }
    });
    port
}

async fn git(cwd: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "credential.helper=",
            "-c",
            "init.defaultBranch=trunk",
        ])
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

struct World {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
    port: u16,
    upstream_port: u16,
    stand: Arc<Stand>,
    live: Arc<gitgate::proxy::Live>,
    state: Arc<State>,
}

impl World {
    async fn new(tune: impl FnOnce(&mut Config)) -> World {
        World::with_lag(Duration::ZERO, tune).await
    }

    async fn with_lag(lag: Duration, tune: impl FnOnce(&mut Config)) -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let bare = root.join(OWNER).join("demo.git");
        std::fs::create_dir_all(&bare).unwrap();
        assert!(git(&bare, &["init", "-q", "--bare", "-b", "trunk"]).await.0);
        let seed = root.join("seed");
        std::fs::create_dir_all(&seed).unwrap();
        assert!(git(&seed, &["init", "-q", "-b", "trunk"]).await.0);
        assert!(
            git(&seed, &["commit", "-q", "--allow-empty", "-m", "one"])
                .await
                .0
        );
        assert!(
            git(
                &seed,
                &[
                    "push",
                    "-q",
                    bare.to_str().unwrap(),
                    "trunk",
                    "trunk:main",
                    "trunk:feature"
                ]
            )
            .await
            .0
        );
        let stand = Arc::new(Stand {
            root: root.clone(),
            minted: Mutex::new(vec![]),
            lag,
        });
        let s = stand.clone();
        let up = listen(move |req| upstream(req, s.clone())).await;
        let mut cfg = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream: format!("http://127.0.0.1:{up}"),
            api: format!("http://127.0.0.1:{up}"),
            owners: vec![OWNER.into()],
            credential: Credential::Token {
                value: Some(TOKEN.into()),
                file: None,
            },
            default_mode: Mode::Unmanaged,
            callers: from_mode_settings(vec!["127.0.0.1/32".parse().unwrap()], None, vec![], None),
            trusted_proxies: vec![],
            policy: Policy::default(),
            user_agent: "Mozilla/5.0".into(),
            max_command_bytes: 1 << 20,
            upstream_timeout: Duration::from_secs(60),
            ..Config::default()
        };
        tune(&mut cfg);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let state = Arc::new(State::new(cfg));
        let live = gitgate::proxy::Live::new(state.clone());
        tokio::spawn(gitgate::serve_live(l, live.clone(), std::future::pending()));
        World {
            _dir: dir,
            root,
            port,
            upstream_port: up,
            stand,
            live,
            state,
        }
    }

    fn url(&self, mode: &str) -> String {
        let prefix = if mode.is_empty() {
            String::new()
        } else {
            format!("/{mode}")
        };
        format!("http://127.0.0.1:{}{prefix}/{OWNER}/demo.git", self.port)
    }

    /// Clones through gitgate, commits, and pushes `refs`.
    async fn push(&self, url: &str, refs: &[&str]) -> (bool, String) {
        let work = tempfile::tempdir_in(&self.root).unwrap();
        let (ok, err) = git(work.path(), &["clone", "-q", url, "."]).await;
        assert!(ok, "clone: {err}");
        // A message of its own, so two pushes in the same second are not the same commit.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let msg = format!(
            "two {}",
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        assert!(
            git(work.path(), &["commit", "-q", "--allow-empty", "-m", &msg])
                .await
                .0
        );
        let mut args = vec!["push", "origin"];
        args.extend_from_slice(refs);
        git(work.path(), &args).await
    }

    async fn head(&self, r: &str) -> Option<String> {
        let out = Command::new("git")
            .args(["--git-dir"])
            .arg(self.root.join(OWNER).join("demo.git"))
            .args(["rev-parse", "-q", "--verify", r])
            .output()
            .await
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn managed_has_full_access() {
    let w = World::new(|_| {}).await;
    let before = w.head("main").await;
    let (ok, err) = w
        .push(&w.url("managed"), &["HEAD:main", "HEAD:refs/tags/v1"])
        .await;
    assert!(ok, "{err}");
    assert_ne!(w.head("main").await, before);
    assert_eq!(w.head("v1").await, w.head("main").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn unmanaged_pushes_branches_and_refuses_protected_refs_and_tags() {
    let w = World::new(|_| {}).await;
    let (ok, err) = w
        .push(
            &w.url("unmanaged"),
            &["HEAD:claude/plan-42", "HEAD:feature"],
        )
        .await;
    assert!(ok, "{err}");
    assert_eq!(w.head("claude/plan-42").await, w.head("feature").await);
    for (r, why) in [
        ("main", "unmanaged: main is protected"),
        ("trunk", "unmanaged: trunk is protected"),
        ("release/2026.11", "unmanaged: release/2026.11 is protected"),
        ("refs/tags/v2", "unmanaged: no tags"),
    ] {
        let name = r.trim_start_matches("refs/tags/");
        let before = w.head(name).await;
        let (ok, err) = w.push(&w.url("unmanaged"), &[&format!("HEAD:{r}")]).await;
        assert!(!ok, "{r} was pushed");
        assert!(err.contains(why), "{r}: {err}");
        assert_eq!(w.head(name).await, before, "{r} changed upstream");
    }
    let (ok, _) = w
        .push(&w.url("unmanaged"), &["HEAD:main", "HEAD:claude/plan-43"])
        .await;
    assert!(!ok);
    assert_eq!(
        w.head("claude/plan-43").await,
        None,
        "one refused ref refuses the whole push"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_url_without_a_mode_takes_the_default() {
    let w = World::new(|_| {}).await;
    let (ok, err) = w.push(&w.url(""), &["HEAD:main"]).await;
    assert!(!ok);
    assert!(err.contains("unmanaged: main is protected"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn callers_are_admitted_by_network_or_secret_and_unmanaged_never_reaches_managed() {
    // Nobody by address; unmanaged by its secret only.
    let w = World::new(|c| {
        c.callers = from_mode_settings(vec![], Some("m-secret"), vec![], Some("u-secret"));
    })
    .await;
    let with = |s: &str, mode: &str| w.url(mode).replace("http://", &format!("http://x:{s}@"));
    let tmp = tempfile::tempdir().unwrap();
    assert!(
        !git(tmp.path(), &["ls-remote", &w.url("managed")]).await.0,
        "no secret"
    );
    assert!(
        !git(tmp.path(), &["ls-remote", &with("u-secret", "managed")])
            .await
            .0,
        "unmanaged secret on managed"
    );
    assert!(
        git(tmp.path(), &["ls-remote", &with("u-secret", "unmanaged")])
            .await
            .0
    );
    assert!(
        git(tmp.path(), &["ls-remote", &with("m-secret", "managed")])
            .await
            .0
    );
    assert!(
        git(tmp.path(), &["ls-remote", &with("m-secret", "unmanaged")])
            .await
            .0,
        "managed admits unmanaged too"
    );
    assert!(
        !git(tmp.path(), &["ls-remote", &with("wrong", "unmanaged")])
            .await
            .0
    );
    let (ok, err) = w.push(&with("m-secret", "managed"), &["HEAD:main"]).await;
    assert!(ok, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_owner_is_not_served() {
    let w = World::new(|_| {}).await;
    let tmp = tempfile::tempdir().unwrap();
    let url = w.url("managed").replace(OWNER, "someone-else");
    assert!(!git(tmp.path(), &["ls-remote", &url]).await.0);
}

/// `cargo test --release --test git bench -- --ignored --nocapture`: a 256 MB clone, straight from the upstream and through gitgate.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn bench_clone_overhead() {
    let cache = tempfile::tempdir().unwrap();
    let w = World::new(|_| {}).await;
    let wc = World::new(|c| c.cache_dir = Some(cache.path().join("cache"))).await;
    for w in [&w, &wc] {
        big_repo(w).await;
    }
    let direct = w.url("managed").replace(
        &format!(":{}/managed", w.port),
        &format!(":{}", w.upstream_port),
    );
    for (name, url) in [
        ("direct ", direct),
        ("gitgate", w.url("managed")),
        // The first clone fills the mirror; the best of three is a clone from the cache.
        ("cached ", wc.url("managed")),
    ] {
        let auth = format!(
            "http.extraHeader=Authorization: Basic {}",
            base64_encode(&format!("x-access-token:{TOKEN}"))
        );
        let mut best = f64::MAX;
        for _ in 0..3 {
            let d = tempfile::tempdir().unwrap();
            let t = std::time::Instant::now();
            let mut args = vec!["clone", "-q", "--bare", &url, "x"];
            if name.starts_with("direct") {
                args.splice(0..0, ["-c", auth.as_str()]);
            }
            let (ok, err) = git(d.path(), &args).await;
            assert!(ok, "{name}: {err}");
            best = best.min(t.elapsed().as_secs_f64());
        }
        println!("{name}: best of 3 {best:.2} s, {:.0} MB/s", 256.0 / best);
    }
    println!(
        "cached: {} hits, {} updated, {} fallbacks",
        cached(&wc, "hit"),
        cached(&wc, "updated"),
        cached(&wc, "fallback")
    );
}

/// Replaces the stand-in's trunk with one commit of 256 MiB of incompressible data.
async fn big_repo(w: &World) {
    let seed = w.root.join("big");
    std::fs::create_dir_all(&seed).unwrap();
    let mut data = vec![0u8; 256 << 20];
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for b in data.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    std::fs::write(seed.join("blob"), &data).unwrap();
    assert!(git(&seed, &["init", "-q", "-b", "trunk"]).await.0);
    assert!(git(&seed, &["add", "blob"]).await.0);
    assert!(git(&seed, &["commit", "-q", "-m", "big"]).await.0);
    let bare = w.root.join(OWNER).join("demo.git");
    assert!(
        git(
            &seed,
            &["push", "-q", "-f", bare.to_str().unwrap(), "trunk"]
        )
        .await
        .0
    );
}

#[test]
fn the_binary_answers_version_and_help_without_starting() {
    let bin = env!("CARGO_BIN_EXE_gitgate");
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("gitgate {}", env!("CARGO_PKG_VERSION"))
    );
    let out = std::process::Command::new(bin).arg("-h").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("https://gitgate.ailio.dev"));
    let out = std::process::Command::new(bin)
        .arg("serve")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

/// The audit records in `path`, waiting (briefly) until there are at least `n`.
async fn audit(path: &Path, n: usize) -> Vec<serde_json::Value> {
    for _ in 0..100 {
        let lines: Vec<serde_json::Value> = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        if lines.len() >= n {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("fewer than {n} audit records in {}", path.display());
}

fn callers_file(dir: &Path, text: &str) -> Vec<gitgate::callers::Caller> {
    let p = dir.join("callers.toml");
    std::fs::write(&p, text).unwrap();
    gitgate::callers::load(&p).unwrap()
}

fn sha(s: &str) -> String {
    gitgate::callers::sha256_hex(s)
}

#[tokio::test(flavor = "multi_thread")]
async fn named_callers_are_told_apart_in_the_audit_log_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let callers = callers_file(
        dir.path(),
        &format!(
            "[[caller]]\nname = \"agent-a\"\nsecret_sha256 = \"{}\"\n\n[[caller]]\nname = \"agent-b\"\nsecret_sha256 = \"{}\"\n\n\
             [[caller]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\nmodes = [\"managed\"]\n\n\
             [[caller]]\nname = \"old\"\nsecret_sha256 = \"{}\"\nrevoked = true\n",
            sha("sa"),
            sha("sb"),
            sha("so"),
            sha("sold")
        ),
    );
    let w = World::new(|c| {
        c.callers = callers;
        c.audit.file = Some(log.clone());
    })
    .await;
    let as_ = |s: &str, mode: &str| w.url(mode).replace("http://", &format!("http://x:{s}@"));
    let (ok, err) = w.push(&as_("sa", "unmanaged"), &["HEAD:agent-a/one"]).await;
    assert!(ok, "{err}");
    let (ok, err) = w.push(&as_("sb", "unmanaged"), &["HEAD:main"]).await;
    assert!(!ok);
    assert!(
        err.contains("main is protected; push a branch of your own"),
        "{err}"
    );
    let tmp = tempfile::tempdir().unwrap();
    assert!(
        !git(tmp.path(), &["ls-remote", &as_("sa", "managed")])
            .await
            .0,
        "agent-a is unmanaged only"
    );
    assert!(
        !git(tmp.path(), &["ls-remote", &as_("sold", "unmanaged")])
            .await
            .0,
        "revoked"
    );
    let (ok, err) = w.push(&as_("so", "managed"), &["HEAD:main"]).await;
    assert!(ok, "{err}");

    let recs = audit(&log, 3).await;
    let a = &recs[0];
    assert_eq!(a["caller"], "agent-a");
    assert_eq!(a["mode"], "unmanaged");
    assert_eq!(a["repo"], "acme/demo");
    assert_eq!(a["decision"], "forwarded");
    assert_eq!(a["outcome"], "accepted");
    assert_eq!(a["refs"][0]["ref"], "refs/heads/agent-a/one");
    assert_eq!(a["refs"][0]["upstream"], "ok");
    assert_eq!(a["refs"][0]["new"], w.head("agent-a/one").await.unwrap());
    assert!(a["bytes_up"].as_u64().unwrap() > 0 && a["bytes_down"].as_u64().unwrap() > 0);
    let b = &recs[1];
    assert_eq!(
        (&b["caller"], &b["decision"], &b["outcome"]),
        (&"agent-b".into(), &"refused".into(), &"refused".into())
    );
    assert!(
        b["refs"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("main is protected")
    );
    assert_eq!(
        (&recs[2]["caller"], &recs[2]["mode"], &recs[2]["outcome"]),
        (&"ops".into(), &"managed".into(), &"accepted".into())
    );

    let m = w.state.metrics.render();
    for line in [
        "gitgate_pushes_total{mode=\"unmanaged\",caller=\"agent-a\",outcome=\"accepted\"} 1",
        "gitgate_pushes_total{mode=\"unmanaged\",caller=\"agent-b\",outcome=\"refused\"} 1",
        "gitgate_pushes_total{mode=\"managed\",caller=\"ops\",outcome=\"accepted\"} 1",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }
    assert!(
        w.state
            .metrics
            .get("gitgate_refused_callers_total", &[("mode", "managed")])
            >= 1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ref_the_upstream_rejects_is_counted_as_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = World::new(|c| c.audit.file = Some(log.clone())).await;
    // The stand-in's own hook declines one branch, as branch protection or a ruleset would on GitHub.
    let hook = w.root.join(OWNER).join("demo.git/hooks/update");
    std::fs::write(
        &hook,
        "#!/bin/sh\ncase \"$1\" in refs/heads/blocked*) echo declined >&2; exit 1;; esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let (ok, err) = w
        .push(&w.url("unmanaged"), &["HEAD:blocked", "HEAD:fine"])
        .await;
    assert!(!ok);
    assert!(err.contains("blocked"), "{err}");
    let (ok, _) = w.push(&w.url("managed"), &["HEAD:blocked-too"]).await;
    assert!(!ok);
    let recs = audit(&log, 2).await;
    assert_eq!(recs[0]["outcome"], "partial", "{}", recs[0]);
    let refs = recs[0]["refs"].as_array().unwrap();
    let by = |r: &str| refs.iter().find(|x| x["ref"] == r).unwrap().clone();
    assert_eq!(by("refs/heads/blocked")["upstream"], "ng");
    assert_eq!(by("refs/heads/blocked")["upstream_reason"], "hook declined");
    assert_eq!(by("refs/heads/fine")["upstream"], "ok");
    assert_eq!(recs[1]["outcome"], "rejected");
    let m = w.state.metrics.render();
    assert!(
        m.contains("gitgate_ref_updates_total{mode=\"unmanaged\",outcome=\"ng\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("gitgate_ref_updates_total{mode=\"unmanaged\",outcome=\"ok\"} 1"),
        "{m}"
    );
    assert!(m.contains("outcome=\"rejected\"} 1"), "{m}");
}

/// A throwaway App key, or None when openssl is missing.
fn app_key() -> Option<String> {
    let out = std::process::Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

fn app(key: String) -> Credential {
    Credential::app("1", key)
}

#[tokio::test(flavor = "multi_thread")]
async fn app_tokens_are_minted_per_repository_and_purpose() {
    let Some(key) = app_key() else { return };
    let w = World::new(|c| c.credential = app(key)).await;
    let (ok, err) = w.push(&w.url("unmanaged"), &["HEAD:agent/one"]).await;
    assert!(ok, "{err}");
    let (ok, err) = w.push(&w.url("managed"), &["HEAD:main"]).await;
    assert!(ok, "{err}");
    let bodies: Vec<serde_json::Value> = w
        .stand
        .minted
        .lock()
        .unwrap()
        .iter()
        .map(|(_, _, b)| b.clone())
        .collect();
    // The clones share one fetch token; each kind of push has its own. Every one names the repository alone.
    assert_eq!(bodies.len(), 3, "{bodies:?}");
    for b in &bodies {
        assert_eq!(b["repositories"], serde_json::json!(["demo"]), "{b}");
    }
    let fetch = serde_json::json!({ "contents": "read", "metadata": "read" });
    let unmanaged = serde_json::json!({ "contents": "write", "metadata": "read" });
    assert_eq!(bodies[0]["permissions"], fetch, "the first clone");
    assert_eq!(bodies[1]["permissions"], unmanaged, "the unmanaged push");
    assert!(bodies[1]["permissions"].get("workflows").is_none());
    // Managed with no permissions configured asks for everything the installation has.
    assert_eq!(bodies[2], serde_json::json!({ "repositories": ["demo"] }));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_token_the_upstream_has_not_caught_up_with_is_retried() {
    let Some(key) = app_key() else { return };
    let w = World::with_lag(Duration::from_millis(1200), |c| c.credential = app(key)).await;
    let tmp = tempfile::tempdir().unwrap();
    let t = Instant::now();
    let (ok, err) = git(tmp.path(), &["clone", "-q", &w.url("managed"), "x"]).await;
    assert!(ok, "{err}");
    assert!(t.elapsed() >= Duration::from_millis(1000));
    assert!(w.state.metrics.get("gitgate_token_retries_total", &[]) >= 1);
    // A clone later reuses the token, which the upstream now honours.
    let (ok, err) = git(tmp.path(), &["clone", "-q", &w.url("managed"), "y"]).await;
    assert!(ok, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn responses_carry_a_request_id() {
    let w = World::new(|_| {}).await;
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let res = client
        .request(
            Request::get(format!(
                "{}/info/refs?service=git-upload-pack",
                w.url("managed")
            ))
            .header("x-request-id", "abc-123")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.headers()["x-request-id"], "abc-123");
    let res = client
        .request(
            Request::get(format!(
                "{}/info/refs?service=git-upload-pack",
                w.url("managed")
            ))
            .header("x-request-id", "no spaces allowed")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.headers()["x-request-id"].len(), 16);
}

/// Two named callers, agent-a (secret "sa") and agent-b (secret "sb"), unmanaged only; `extra` is appended to agent-a.
fn two_agents(dir: &Path, extra_a: &str) -> Vec<gitgate::callers::Caller> {
    callers_file(
        dir,
        &format!(
            "[[caller]]\nname = \"agent-a\"\nsecret_sha256 = \"{}\"\n{extra_a}\n\n[[caller]]\nname = \"agent-b\"\nsecret_sha256 = \"{}\"\n",
            sha("sa"),
            sha("sb")
        ),
    )
}

impl World {
    fn as_caller(&self, secret: &str, mode: &str) -> String {
        self.url(mode)
            .replace("http://", &format!("http://x:{secret}@"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shallow_clone_can_push_its_branch() {
    let w = World::new(|_| {}).await;
    // Give the repository some history, so a depth-1 clone is really shallow.
    let work = tempfile::tempdir_in(&w.root).unwrap();
    assert!(
        git(work.path(), &["clone", "-q", &w.url("managed"), "."])
            .await
            .0
    );
    for m in ["two", "three"] {
        assert!(
            git(work.path(), &["commit", "-q", "--allow-empty", "-m", m])
                .await
                .0
        );
    }
    assert!(
        git(work.path(), &["push", "-q", "origin", "HEAD:feature"])
            .await
            .0
    );
    let shallow = tempfile::tempdir_in(&w.root).unwrap();
    let (ok, err) = git(
        shallow.path(),
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            "--branch",
            "feature",
            &w.url("unmanaged"),
            ".",
        ],
    )
    .await;
    assert!(ok, "{err}");
    assert!(shallow.path().join(".git/shallow").exists());
    assert!(
        git(
            shallow.path(),
            &["commit", "-q", "--allow-empty", "-m", "four"]
        )
        .await
        .0
    );
    let (ok, err) = git(shallow.path(), &["push", "origin", "HEAD:agent-shallow"]).await;
    assert!(ok, "{err}");
    assert!(w.head("agent-shallow").await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn agents_push_only_their_own_namespace_and_delete_only_their_own_branches() {
    let dir = tempfile::tempdir().unwrap();
    let callers = two_agents(dir.path(), "");
    let w = World::new(|c| {
        c.callers = callers;
        c.policy.branches = vec!["agent/{caller}/*".into()];
        c.policy.deletes = gitgate::pkt::Deletes::Own;
    })
    .await;
    let (ok, err) = w
        .push(&w.as_caller("sa", "unmanaged"), &["HEAD:agent/agent-a/fix"])
        .await;
    assert!(ok, "{err}");
    for r in ["agent/agent-b/fix", "feature", "scratch"] {
        let (ok, err) = w
            .push(&w.as_caller("sa", "unmanaged"), &[&format!("HEAD:{r}")])
            .await;
        assert!(!ok, "{r}");
        assert!(
            err.contains("agent-a may push only branches matching agent/agent-a/*"),
            "{err}"
        );
    }
    let (ok, err) = w
        .push(&w.as_caller("sb", "unmanaged"), &[":agent/agent-a/fix"])
        .await;
    assert!(!ok);
    assert!(
        err.contains("agent-b may push only branches matching agent/agent-b/*"),
        "{err}"
    );
    let (ok, err) = w
        .push(&w.as_caller("sa", "unmanaged"), &[":agent/agent-a/fix"])
        .await;
    assert!(ok, "{err}");
    assert_eq!(w.head("agent/agent-a/fix").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn deletes_are_refused_by_default_in_unmanaged_mode() {
    let w = World::new(|_| {}).await;
    let (ok, err) = w.push(&w.url("unmanaged"), &[":feature"]).await;
    assert!(!ok);
    assert!(err.contains("unmanaged: no deletes"), "{err}");
    assert!(w.head("feature").await.is_some());
    let (ok, err) = w.push(&w.url("managed"), &[":feature"]).await;
    assert!(ok, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn repository_allowlists_hide_other_repositories() {
    let dir = tempfile::tempdir().unwrap();
    let mut callers = two_agents(dir.path(), "repos = [\"acme/demo\"]");
    callers.extend(from_mode_settings(vec![], Some("m"), vec![], None));
    let w = World::new(|c| {
        c.callers = callers;
        c.unmanaged_repos = vec!["acme/other-*".into()];
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let (ok, err) = git(tmp.path(), &["ls-remote", &w.as_caller("sb", "unmanaged")]).await;
    assert!(!ok);
    assert!(
        err.contains("not found, or not open to this caller"),
        "{err}"
    );
    assert!(
        git(tmp.path(), &["ls-remote", &w.as_caller("sa", "unmanaged")])
            .await
            .0,
        "agent-a's own list"
    );
    assert!(
        git(tmp.path(), &["ls-remote", &w.as_caller("m", "managed")])
            .await
            .0,
        "managed has no list"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn report_only_rules_log_and_count_but_do_not_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let w = World::new(|c| {
        c.policy.branches = vec!["agent/*".into()];
        c.policy.evaluate = vec![gitgate::pkt::Rule::Branches];
        c.audit.file = Some(log.clone());
    })
    .await;
    let (ok, err) = w
        .push(&w.url("unmanaged"), &["HEAD:not-an-agent-branch"])
        .await;
    assert!(ok, "{err}");
    let (ok, _) = w.push(&w.url("unmanaged"), &["HEAD:main"]).await;
    assert!(!ok, "older rules still enforce");
    let recs = audit(&log, 2).await;
    assert_eq!(recs[0]["refs"][0]["decision"], "evaluated");
    assert!(
        recs[0]["refs"][0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("branches (report-only)")
    );
    assert_eq!(recs[0]["outcome"], "accepted");
    assert_eq!(
        w.state
            .metrics
            .get("gitgate_policy_evaluated_total", &[("rule", "branches")]),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_over_its_rate_limit_is_told_when_to_retry() {
    let dir = tempfile::tempdir().unwrap();
    let callers = two_agents(dir.path(), "rate_per_minute = 2");
    let w = World::new(|c| c.callers = callers).await;
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let get = || {
        Request::get(format!(
            "{}/info/refs?service=git-upload-pack",
            w.url("unmanaged")
        ))
        .header("authorization", format!("Basic {}", base64_encode("x:sa")))
        .body(Full::new(Bytes::new()))
        .unwrap()
    };
    assert_eq!(client.request(get()).await.unwrap().status(), 200);
    assert_eq!(client.request(get()).await.unwrap().status(), 200);
    let res = client.request(get()).await.unwrap();
    assert_eq!(res.status(), 429);
    assert_eq!(res.headers()["retry-after"], "30");
    let tmp = tempfile::tempdir().unwrap();
    assert!(
        git(tmp.path(), &["ls-remote", &w.as_caller("sb", "unmanaged")])
            .await
            .0,
        "agent-b has its own bucket"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_caller_fetches_but_cannot_push() {
    let dir = tempfile::tempdir().unwrap();
    let callers = two_agents(dir.path(), "read_only = true");
    let w = World::new(|c| c.callers = callers).await;
    let (ok, err) = w
        .push(&w.as_caller("sa", "unmanaged"), &["HEAD:agent-ro"])
        .await;
    assert!(!ok);
    assert!(
        err.contains("pushes are switched off for agent-a for now (read-only)"),
        "{err}"
    );
    let (ok, err) = w
        .push(&w.as_caller("sb", "unmanaged"), &["HEAD:agent-rw"])
        .await;
    assert!(ok, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn branch_ownership_lets_an_agent_update_only_branches_it_created() {
    let dir = tempfile::tempdir().unwrap();
    let callers = two_agents(dir.path(), "");
    let state = dir.path().join("state");
    let w = World::new(|c| {
        c.callers = callers;
        c.state_dir = Some(state.clone());
        c.branch_ownership = true;
        c.policy.deletes = gitgate::pkt::Deletes::Own;
    })
    .await;
    let a = w.as_caller("sa", "unmanaged");
    let b = w.as_caller("sb", "unmanaged");
    let (ok, err) = w.push(&a, &["HEAD:shared"]).await;
    assert!(ok, "{err}");
    let (ok, err) = w.push(&a, &["+HEAD:shared"]).await;
    assert!(ok, "its own branch, again: {err}");
    let (ok, err) = w.push(&b, &["+HEAD:shared"]).await;
    assert!(!ok);
    assert!(err.contains("shared belongs to agent-a"), "{err}");
    let (ok, err) = w.push(&a, &["+HEAD:feature"]).await;
    assert!(!ok, "created outside gitgate");
    assert!(
        err.contains("feature was not created through gitgate by agent-a"),
        "{err}"
    );
    let (ok, err) = w.push(&b, &[":shared"]).await;
    assert!(!ok, "not b's to delete: {err}");
    // A first push the upstream rejects claims nothing.
    let hook = w.root.join(OWNER).join("demo.git/hooks/update");
    std::fs::write(
        &hook,
        "#!/bin/sh\ncase \"$1\" in refs/heads/nope*) exit 1;; esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let (ok, _) = w.push(&a, &["HEAD:nope"]).await;
    assert!(!ok);
    let ledger = w.state.ledger.clone().unwrap();
    for _ in 0..50 {
        if ledger.owner("acme/demo", "nope").await.unwrap().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(ledger.owner("acme/demo", "nope").await.unwrap(), None);
    // The owner deletes its branch; the claim goes with it.
    let (ok, err) = w.push(&a, &[":shared"]).await;
    assert!(ok, "{err}");
    for _ in 0..50 {
        if ledger.owner("acme/demo", "shared").await.unwrap().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(ledger.owner("acme/demo", "shared").await.unwrap(), None);
    let (ok, err) = w.push(&b, &["HEAD:shared"]).await;
    assert!(ok, "free again: {err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn gitgate_can_serve_tls_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    let made = std::process::Command::new("openssl")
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
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !made {
        return;
    }
    let w = World::new(|c| c.tls = Some((cert.clone(), key.clone()))).await;
    let url = w.url("unmanaged").replace("http://", "https://");
    let ca = format!("http.sslCAInfo={}", cert.display());
    let work = tempfile::tempdir().unwrap();
    let (ok, err) = git(work.path(), &["-c", &ca, "clone", "-q", &url, "."]).await;
    assert!(ok, "{err}");
    assert!(
        git(work.path(), &["commit", "-q", "--allow-empty", "-m", "tls"])
            .await
            .0
    );
    let (ok, err) = git(
        work.path(),
        &["-c", &ca, "push", "-q", "origin", "HEAD:over-tls"],
    )
    .await;
    assert!(ok, "{err}");
    assert!(w.head("over-tls").await.is_some());
    let (ok, _) = git(work.path(), &["ls-remote", &w.url("unmanaged")]).await;
    assert!(!ok, "plain HTTP is not served on a TLS listener");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reload_applies_a_new_callers_file_and_keeps_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let callers = two_agents(dir.path(), "");
    let w = World::new(|c| c.callers = callers.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    assert!(
        git(tmp.path(), &["ls-remote", &w.as_caller("sa", "unmanaged")])
            .await
            .0
    );
    // agent-a is revoked and agent-c added; the policy changes too.
    let mut cfg = w.state.cfg.clone();
    cfg.callers = callers_file(
        dir.path(),
        &format!(
            "[[caller]]\nname = \"agent-a\"\nsecret_sha256 = \"{}\"\nrevoked = true\n\n[[caller]]\nname = \"agent-c\"\nsecret_sha256 = \"{}\"\n",
            sha("sa"),
            sha("sc")
        ),
    );
    cfg.policy.read_only = true;
    cfg.listen = "127.0.0.1:1".parse().unwrap();
    w.live.reload(cfg);
    assert!(
        !git(tmp.path(), &["ls-remote", &w.as_caller("sa", "unmanaged")])
            .await
            .0,
        "revoked without a restart"
    );
    assert!(
        git(tmp.path(), &["ls-remote", &w.as_caller("sc", "unmanaged")])
            .await
            .0,
        "added without a restart"
    );
    let (ok, err) = w
        .push(&w.as_caller("sc", "unmanaged"), &["HEAD:agent-c"])
        .await;
    assert!(!ok && err.contains("read-only"), "{err}");
    let now = w.live.get();
    assert!(
        Arc::ptr_eq(&now.metrics, &w.state.metrics),
        "metrics carry over"
    );
    assert!(
        Arc::ptr_eq(&now.tokens, &w.state.tokens),
        "the token cache carries over"
    );
    assert_eq!(now.cfg.listen, w.state.cfg.listen, "the listener stays");
}

fn cached(w: &World, result: &str) -> u64 {
    w.state
        .metrics
        .get("gitgate_cache_requests_total", &[("result", result)])
}

async fn rev(dir: &Path, r: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "-q", "--verify", r])
        .current_dir(dir)
        .output()
        .await
        .unwrap();
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A World with the fetch cache in `<tempdir>/cache`.
async fn cached_world() -> (World, tempfile::TempDir) {
    let cache = tempfile::tempdir().unwrap();
    let dir = cache.path().join("cache");
    let w = World::new(|c| c.cache_dir = Some(dir)).await;
    (w, cache)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_serves_clones_and_stays_fresh() {
    let (w, cache) = cached_world().await;
    let url = w.url("managed");
    let a = tempfile::tempdir().unwrap();
    let (ok, err) = git(a.path(), &["clone", "-q", &url, "."]).await;
    assert!(ok, "{err}");
    assert_eq!((cached(&w, "updated"), cached(&w, "hit")), (1, 0));
    let mirror = cache.path().join("cache").join(OWNER).join("demo.git");
    assert!(mirror.join("HEAD").exists());
    // The second clone is served from the mirror as it is.
    let b = tempfile::tempdir().unwrap();
    let (ok, err) = git(b.path(), &["clone", "-q", &url, "."]).await;
    assert!(ok, "{err}");
    assert_eq!(cached(&w, "hit"), 1);
    assert_eq!(
        rev(b.path(), "HEAD").await,
        w.head("refs/heads/trunk").await
    );
    // A push lands upstream; the next fetch through the cache sees it.
    let (ok, err) = w.push(&url, &["HEAD:trunk"]).await;
    assert!(ok, "{err}");
    let (ok, err) = git(a.path(), &["fetch", "-q", "origin"]).await;
    assert!(ok, "{err}");
    assert_eq!(
        rev(a.path(), "origin/trunk").await,
        w.head("refs/heads/trunk").await
    );
    assert_eq!(cached(&w, "fallback"), 0);
    assert!(
        w.state
            .metrics
            .get("gitgate_cache_updates_total", &[("result", "ok")])
            >= 2
    );
    assert!(
        w.state
            .metrics
            .render()
            .contains("# HELP gitgate_cache_requests_total")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_never_serves_a_branch_deleted_upstream() {
    let (w, cache) = cached_world().await;
    let url = w.url("managed");
    let (ok, err) = w.push(&url, &["HEAD:gone"]).await;
    assert!(ok, "{err}");
    let gone = w.head("refs/heads/gone").await.unwrap();
    let a = tempfile::tempdir().unwrap();
    let (ok, err) = git(a.path(), &["clone", "-q", &url, "."]).await;
    assert!(ok, "{err}");
    assert_eq!(
        rev(a.path(), "origin/gone").await.as_deref(),
        Some(gone.as_str())
    );
    let mirror = cache.path().join("cache").join(OWNER).join("demo.git");
    let in_mirror = |r: &'static str| {
        let mirror = mirror.clone();
        async move {
            Command::new("git")
                .arg("--git-dir")
                .arg(&mirror)
                .args(["rev-parse", "-q", "--verify", r])
                .output()
                .await
                .unwrap()
                .status
                .success()
        }
    };
    assert!(in_mirror("refs/heads/gone").await);
    // Deleted upstream: a fetch of its commit by id is not served from the mirror (which still has the objects).
    let bare = w.root.join(OWNER).join("demo.git");
    assert!(git(&bare, &["update-ref", "-d", "refs/heads/gone"]).await.0);
    let before = (
        cached(&w, "hit"),
        cached(&w, "updated"),
        cached(&w, "fallback"),
    );
    let b = tempfile::tempdir().unwrap();
    assert!(git(b.path(), &["init", "-q"]).await.0);
    let _ = git(b.path(), &["fetch", "-q", &url, &gone]).await;
    assert_eq!(cached(&w, "fallback"), before.2 + 1);
    assert_eq!(
        (cached(&w, "hit"), cached(&w, "updated")),
        (before.0, before.1)
    );
    // The next clone updates the mirror, which then no longer has the branch.
    let c = tempfile::tempdir().unwrap();
    let (ok, err) = git(c.path(), &["clone", "-q", &url, "."]).await;
    assert!(ok, "{err}");
    assert_eq!(rev(c.path(), "origin/gone").await, None);
    assert!(!in_mirror("refs/heads/gone").await);
    assert!(in_mirror("refs/heads/trunk").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_serves_protocol_v0_v2_and_shallow_fetches() {
    let (w, _cache) = cached_world().await;
    let url = w.url("unmanaged");
    let want = w.head("refs/heads/trunk").await;
    let mut served = 0;
    for args in [
        vec!["-c", "protocol.version=2", "clone", "-q", &url, "."],
        vec!["-c", "protocol.version=0", "clone", "-q", &url, "."],
        vec!["clone", "-q", "--depth", "1", &url, "."],
        vec![
            "-c",
            "protocol.version=0",
            "clone",
            "-q",
            "--depth",
            "1",
            &url,
            ".",
        ],
    ] {
        let d = tempfile::tempdir().unwrap();
        let (ok, err) = git(d.path(), &args).await;
        assert!(ok, "{args:?}: {err}");
        assert_eq!(rev(d.path(), "HEAD").await, want, "{args:?}");
        // Served locally (a v0 shallow clone takes two requests).
        let now = cached(&w, "hit") + cached(&w, "updated");
        assert!(now > served, "{args:?}");
        served = now;
    }
    assert_eq!(cached(&w, "fallback"), 0);
    // A shallow clone deepens through the cache too.
    let (ok, err) = w.push(&url, &["HEAD:more"]).await;
    assert!(ok, "{err}");
    let d = tempfile::tempdir().unwrap();
    let (ok, err) = git(
        d.path(),
        &["clone", "-q", "--depth", "1", "-b", "more", &url, "."],
    )
    .await;
    assert!(ok, "{err}");
    let (ok, err) = git(d.path(), &["fetch", "-q", "--deepen", "1"]).await;
    assert!(ok, "{err}");
    assert_eq!(cached(&w, "fallback"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_falls_back_upstream_when_it_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a-file");
    std::fs::write(&file, "").unwrap();
    let w = World::new(|c| c.cache_dir = Some(file.join("cache"))).await;
    let d = tempfile::tempdir().unwrap();
    let (ok, err) = git(d.path(), &["clone", "-q", &w.url("managed"), "."]).await;
    assert!(ok, "{err}");
    assert_eq!(
        rev(d.path(), "HEAD").await,
        w.head("refs/heads/trunk").await
    );
    assert_eq!(cached(&w, "fallback"), 1);
    assert_eq!(cached(&w, "hit") + cached(&w, "updated"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_evicts_the_least_recently_used_mirror() {
    let cache = tempfile::tempdir().unwrap();
    let dir = cache.path().join("cache");
    // A stale mirror of another repository, and a budget that cannot hold both.
    let old = dir.join(OWNER).join("old.git");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("junk"), vec![0u8; 1 << 20]).unwrap();
    let w = World::new(|c| {
        c.cache_dir = Some(dir.clone());
        c.cache_max_bytes = Some(512 << 10);
    })
    .await;
    let d = tempfile::tempdir().unwrap();
    let (ok, err) = git(d.path(), &["clone", "-q", &w.url("managed"), "."]).await;
    assert!(ok, "{err}");
    for _ in 0..100 {
        if !old.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!old.exists());
    assert!(dir.join(OWNER).join("demo.git").join("HEAD").exists());
    assert_eq!(w.state.metrics.get("gitgate_cache_evictions_total", &[]), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cache_reads_gzipped_requests_and_sends_ls_refs_upstream() {
    use std::io::Write;
    let (w, _cache) = cached_world().await;
    let trunk = w.head("refs/heads/trunk").await.unwrap();
    let pkt = |s: &str| format!("{:04x}{s}", s.len() + 4);
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let post = |body: Vec<u8>, gzip: bool| {
        let mut req = Request::post(format!("{}/git-upload-pack", w.url("managed")))
            .header("content-type", "application/x-git-upload-pack-request")
            .header("git-protocol", "version=2");
        if gzip {
            req = req.header("content-encoding", "gzip");
        }
        client.request(req.body(Full::new(Bytes::from(body))).unwrap())
    };
    let fetch = format!(
        "{}{}0001{}{}{}0000",
        pkt("command=fetch\n"),
        pkt("object-format=sha1\n"),
        pkt("no-progress\n"),
        pkt(&format!("want {trunk}\n")),
        pkt("done\n")
    );
    let mut z = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    z.write_all(fetch.as_bytes()).unwrap();
    let res = post(z.finish().unwrap(), true).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()["content-type"],
        "application/x-git-upload-pack-result"
    );
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(
        body.windows(8).any(|w| w == b"packfile"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(cached(&w, "updated"), 1);
    // ls-refs is not a fetch: it goes upstream, and is not counted.
    let ls = format!("{}0001{}0000", pkt("command=ls-refs\n"), pkt("peel\n"));
    let res = post(ls.into_bytes(), false).await.unwrap();
    assert_eq!(res.status(), 200);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains(&format!("{trunk} refs/heads/trunk")));
    assert_eq!(
        cached(&w, "hit") + cached(&w, "updated") + cached(&w, "fallback"),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_clones_update_the_mirror_once() {
    let (w, _cache) = cached_world().await;
    let url = w.url("managed");
    let dirs: Vec<_> = (0..6).map(|_| tempfile::tempdir().unwrap()).collect();
    let args = ["clone", "-q", url.as_str(), "."];
    let clones = dirs.iter().map(|d| git(d.path(), &args));
    for (ok, err) in futures_util::future::join_all(clones).await {
        assert!(ok, "{err}");
    }
    assert_eq!(
        w.state
            .metrics
            .get("gitgate_cache_updates_total", &[("result", "ok")]),
        1
    );
    assert_eq!((cached(&w, "updated"), cached(&w, "hit")), (1, 5));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_push_lands_once_an_operator_approves_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut callers = two_agents(dir.path(), "");
    callers.extend(from_mode_settings(vec![], Some("ops"), vec![], None));
    let state_dir = dir.path().join("state");
    let log = dir.path().join("audit.jsonl");
    let w = World::new(|c| {
        c.callers = callers;
        c.state_dir = Some(state_dir.clone());
        c.holds = true;
        c.audit.file = Some(log.clone());
    })
    .await;
    let work = tempfile::tempdir_in(&w.root).unwrap();
    let a = w.as_caller("sa", "unmanaged");
    assert!(git(work.path(), &["clone", "-q", &a, "."]).await.0);
    assert!(
        git(
            work.path(),
            &["commit", "-q", "--allow-empty", "-m", "hotfix"]
        )
        .await
        .0
    );
    let before = w.head("main").await;
    let (ok, err) = git(work.path(), &["push", "origin", "HEAD:main"]).await;
    assert!(!ok);
    assert!(err.contains("main is protected"), "{err}");
    let id = err
        .split("held for approval as ")
        .nth(1)
        .map(|s| s[..12].to_string())
        .unwrap_or_else(|| panic!("no hold id: {err}"));
    assert_eq!(w.head("main").await, before);
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let post = |who: &str| {
        Request::post(format!("http://127.0.0.1:{}/holds/{id}/approve", w.port))
            .header(
                "authorization",
                format!("Basic {}", base64_encode(&format!("x:{who}"))),
            )
            .body(Full::new(Bytes::new()))
            .unwrap()
    };
    assert_eq!(
        client.request(post("sb")).await.unwrap().status(),
        401,
        "an unmanaged caller cannot approve"
    );
    let list = client
        .request(
            Request::get(format!("http://127.0.0.1:{}/holds", w.port))
                .header("authorization", format!("Basic {}", base64_encode("x:ops")))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = list.into_body().collect().await.unwrap().to_bytes();
    let holds: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(holds[0]["id"], id.as_str());
    assert_eq!(holds[0]["caller"], "agent-a");
    assert_eq!(client.request(post("ops")).await.unwrap().status(), 200);
    // The same push again lands; the approval is then used up.
    let (ok, err) = git(work.path(), &["push", "origin", "HEAD:main"]).await;
    assert!(ok, "{err}");
    assert_ne!(w.head("main").await, before);
    assert!(
        git(
            work.path(),
            &["commit", "-q", "--allow-empty", "-m", "another"]
        )
        .await
        .0
    );
    let (ok, err) = git(work.path(), &["push", "origin", "HEAD:main"]).await;
    assert!(!ok, "a new commit needs its own approval");
    assert!(err.contains("held for approval as"), "{err}");
    let recs = audit(&log, 3).await;
    assert!(
        recs.iter()
            .any(|r| r["kind"] == "hold_approval" && r["caller"] == "managed"),
        "{recs:?}"
    );
}
