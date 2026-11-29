//! The pack content policy with real git: a local `git http-backend` stands in for GitHub (as in tests/git.rs), and pushes
//! go through gitgate with `GITGATE_CONTENT_POLICY` on.

use base64::Engine;
use bytes::Bytes;
use gitgate::{
    callers::from_mode_settings,
    config::{Config, Credential, Mode},
    content::{ContentPolicy, Trailer},
    pkt::{Policy, Rule},
    proxy::State,
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command};

const TOKEN: &str = "upstream-token";
const OWNER: &str = "acme";

fn reply(status: u16, body: impl Into<Bytes>) -> Result<Response<Full<Bytes>>, hyper::Error> {
    Ok(Response::builder()
        .status(status)
        .body(Full::new(body.into()))
        .unwrap())
}

/// The stand-in GitHub: git over `git http-backend` for gitgate's token only, and the default-branch API call.
async fn upstream(
    req: Request<Incoming>,
    root: Arc<PathBuf>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{TOKEN}"))
    );
    if auth != want && auth != format!("Bearer {TOKEN}") {
        return reply(401, "");
    }
    let path = req.uri().path().to_string();
    if path.starts_with("/repos/") {
        return reply(200, r#"{"default_branch":"trunk"}"#);
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().to_string();
    let header = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (ctype, proto) = (header("content-type"), header("git-protocol"));
    let body = req.into_body().collect().await?.to_bytes();
    let mut child = Command::new("git")
        .arg("http-backend")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("GIT_PROJECT_ROOT", root.as_path())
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

/// git in `cwd` with a fixed identity and none of the user's configuration; success, stdout and stderr.
async fn git(cwd: &Path, args: &[&str]) -> (bool, String, String) {
    let out = Command::new("git")
        .args(["-c", "credential.helper=", "-c", "init.defaultBranch=trunk"])
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .await
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn ok(cwd: &Path, args: &[&str]) -> String {
    let (ok, out, err) = git(cwd, args).await;
    assert!(ok, "git {args:?}: {err}");
    out
}

/// Pseudo-random, incompressible bytes.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct World {
    dir: tempfile::TempDir,
    port: u16,
    state: Arc<State>,
}

impl World {
    /// An upstream `acme/demo` with `trunk` (a README, a workflow and `big.bin`, 1 MiB of noise) and `wf-change` (trunk
    /// with a changed workflow), behind gitgate with the content policy on, tuned by `tune`.
    async fn new(tune: impl FnOnce(&mut Config, &mut ContentPolicy)) -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("upstream");
        let bare = root.join(OWNER).join("demo.git");
        std::fs::create_dir_all(&bare).unwrap();
        ok(&bare, &["init", "-q", "--bare", "-b", "trunk"]).await;
        let seed = dir.path().join("seed");
        std::fs::create_dir_all(seed.join(".github/workflows")).unwrap();
        ok(&seed, &["init", "-q", "-b", "trunk"]).await;
        std::fs::write(seed.join("README"), "hello\n").unwrap();
        std::fs::write(seed.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
        std::fs::write(seed.join("big.bin"), noise(1 << 20, 7)).unwrap();
        ok(&seed, &["add", "."]).await;
        ok(&seed, &["commit", "-q", "-m", "one"]).await;
        ok(&seed, &["checkout", "-q", "-b", "wf-change"]).await;
        std::fs::write(
            seed.join(".github/workflows/ci.yml"),
            "on: [push, pull_request]\n",
        )
        .unwrap();
        ok(&seed, &["commit", "-q", "-am", "ci: pull requests too"]).await;
        ok(
            &seed,
            &["push", "-q", bare.to_str().unwrap(), "trunk", "wf-change"],
        )
        .await;
        let root = Arc::new(root);
        let up = listen(move |req| upstream(req, root.clone())).await;
        let mut content = ContentPolicy::new(dir.path().join("mirrors"));
        content.spool_dir = dir.path().join("spool");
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
            policy: Policy::default(),
            upstream_timeout: Duration::from_secs(60),
            ..Config::default()
        };
        cfg.audit.file = Some(dir.path().join("audit.jsonl"));
        tune(&mut cfg, &mut content);
        cfg.content = Some(content);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let state = Arc::new(State::new(cfg));
        tokio::spawn(gitgate::serve(l, state.clone(), std::future::pending()));
        World { dir, port, state }
    }

    /// A clone through gitgate's unmanaged URL.
    async fn clone(&self) -> PathBuf {
        let work = tempfile::tempdir_in(self.dir.path()).unwrap().keep();
        let url = format!("http://127.0.0.1:{}/unmanaged/{OWNER}/demo.git", self.port);
        ok(&work, &["clone", "-q", &url, "."]).await;
        work
    }

    async fn head(&self, r: &str) -> Option<String> {
        let bare = self
            .dir
            .path()
            .join("upstream")
            .join(OWNER)
            .join("demo.git");
        let (ok, out, _) = git(&bare, &["rev-parse", "-q", "--verify", r]).await;
        ok.then_some(out)
    }

    /// The audit records so far, waiting (briefly) until there are at least `n`.
    async fn audit(&self, n: usize) -> Vec<serde_json::Value> {
        let path = self.dir.path().join("audit.jsonl");
        for _ in 0..200 {
            let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
                .unwrap_or_default()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            if lines.len() >= n {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("fewer than {n} audit records");
    }

    /// Waits until the spool directory is empty again: every spooled pack and quarantine is removed after its push.
    async fn spool_is_cleaned(&self) {
        let spool = self.dir.path().join("spool");
        for _ in 0..200 {
            if std::fs::read_dir(&spool).unwrap().next().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "left in the spool: {:?}",
            std::fs::read_dir(&spool).unwrap().collect::<Vec<_>>()
        );
    }

    fn checks(&self, result: &str) -> u64 {
        self.state
            .metrics
            .get("gitgate_content_checks_total", &[("result", result)])
    }
}

/// Writes `files` in `work`, commits them with `msg`, and pushes HEAD to `branch`.
async fn commit_and_push(
    work: &Path,
    files: &[(&str, &[u8])],
    msg: &str,
    branch: &str,
) -> (bool, String) {
    for (path, data) in files {
        let p = work.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
        ok(work, &["add", path]).await;
    }
    ok(work, &["commit", "-q", "--allow-empty", "-m", msg]).await;
    let (ok, _, err) = git(work, &["push", "origin", &format!("HEAD:{branch}")]).await;
    (ok, err)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_workflow_change_is_refused_and_an_ordinary_push_lands_intact() {
    let w = World::new(|_, _| {}).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(
        &work,
        &[(".github/workflows/ci.yml", b"on: workflow_dispatch\n")],
        "ci: by hand",
        "agent/wf",
    )
    .await;
    assert!(!pushed, "a workflow change was pushed");
    let sha = ok(&work, &["rev-parse", "--short=7", "HEAD"]).await;
    assert!(
        err.contains(&format!(
            "commit {sha} changes .github/workflows/ci.yml; agents may not change .github/workflows/*: drop that change and push again"
        )),
        "{err}"
    );
    assert_eq!(w.head("agent/wf").await, None, "nothing lands upstream");
    let rec = &w.audit(1).await[0];
    assert_eq!(rec["decision"], "refused");
    assert!(
        rec["refs"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("changes .github/workflows/ci.yml"),
        "{rec}"
    );
    assert_eq!(w.checks("refused"), 1);
    w.spool_is_cleaned().await;

    // Drop the change: an ordinary commit lands, spooled and streamed upstream intact.
    ok(&work, &["reset", "-q", "--hard", "origin/trunk"]).await;
    let (pushed, err) = commit_and_push(
        &work,
        &[
            ("src/lib.rs", b"pub fn f() {}\n"),
            ("notes.bin", &noise(200_000, 3)),
        ],
        "feat: f",
        "agent/ok",
    )
    .await;
    assert!(pushed, "{err}");
    let head = ok(&work, &["rev-parse", "HEAD"]).await;
    assert_eq!(w.head("agent/ok").await.as_deref(), Some(head.as_str()));
    let bare = w.dir.path().join("upstream").join(OWNER).join("demo.git");
    ok(&bare, &["fsck", "--no-progress", "--no-dangling"]).await;
    assert_eq!(
        ok(&bare, &["cat-file", "-s", "agent/ok:notes.bin"]).await,
        "200000"
    );
    let rec = &w.audit(2).await[1];
    assert_eq!(rec["outcome"], "accepted", "{rec}");
    assert_eq!(w.checks("passed"), 1);
    assert!(
        w.state
            .metrics
            .render()
            .contains("gitgate_content_check_milliseconds_total")
    );
    w.spool_is_cleaned().await;
    // The mirror holds no credential.
    let cfg = std::fs::read_to_string(w.dir.path().join("mirrors/acme/demo.git/config")).unwrap();
    assert!(
        !cfg.contains(TOKEN) && !cfg.to_lowercase().contains("extraheader"),
        "{cfg}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn merging_a_branch_that_already_changed_workflows_passes() {
    let w = World::new(|_, _| {}).await;
    let work = w.clone().await;
    std::fs::write(work.join("README"), "hello, agent\n").unwrap();
    ok(&work, &["commit", "-q", "-am", "docs: greet"]).await;
    // A merge taking a workflow version the upstream already has (wf-change's) adds no workflow change of its own.
    ok(&work, &["merge", "-q", "--no-edit", "origin/wf-change"]).await;
    let (pushed, _, err) = git(&work, &["push", "origin", "HEAD:agent/merged"]).await;
    assert!(pushed, "{err}");
    assert!(w.head("agent/merged").await.is_some());

    // But a merge resolution that writes a workflow of its own is refused.
    let work = w.clone().await;
    std::fs::write(work.join("README"), "hello again\n").unwrap();
    ok(&work, &["commit", "-q", "-am", "docs: again"]).await;
    ok(&work, &["merge", "-q", "--no-commit", "origin/wf-change"]).await;
    std::fs::write(work.join(".github/workflows/ci.yml"), "on: schedule\n").unwrap();
    ok(&work, &["commit", "-q", "-am", "merge, with a twist"]).await;
    let (pushed, _, err) = git(&work, &["push", "origin", "HEAD:agent/evil-merge"]).await;
    assert!(!pushed);
    assert!(err.contains("changes .github/workflows/ci.yml"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_paths_scope_what_new_commits_may_touch() {
    let w = World::new(|_, c| c.allow_paths = vec!["src/*".into(), "tests/*".into()]).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(&work, &[("src/a.rs", b"// a\n")], "a", "agent/a").await;
    assert!(pushed, "{err}");
    let (pushed, err) = commit_and_push(&work, &[("docs/b.md", b"b\n")], "b", "agent/b").await;
    assert!(!pushed);
    assert!(
        err.contains("changes docs/b.md, outside the paths agents may change (src/*, tests/*)"),
        "{err}"
    );
    assert_eq!(w.head("agent/b").await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_trailer_must_be_on_every_new_commit() {
    let w = World::new(|_, c| c.require_trailer = Trailer::parse("Co-authored-by")).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(&work, &[("a", b"a")], "no trailer", "agent/t").await;
    assert!(!pushed);
    assert!(
        err.contains("has no Co-authored-by trailer; amend it with `git commit --amend --trailer 'Co-authored-by: ...'`"),
        "{err}"
    );
    assert_eq!(w.head("agent/t").await, None);
    ok(
        &work,
        &[
            "commit",
            "-q",
            "--amend",
            "--no-edit",
            "--trailer",
            "Co-authored-by: Claude <noreply@anthropic.com>",
        ],
    )
    .await;
    let (pushed, _, err) = git(&work, &["push", "origin", "HEAD:agent/t"]).await;
    assert!(pushed, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_over_the_size_cap_is_refused() {
    let w = World::new(|_, c| c.max_blob_bytes = Some(10_000)).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(
        &work,
        &[
            ("small.txt", b"fine"),
            ("assets/huge.bin", &noise(50_000, 5)),
        ],
        "assets",
        "agent/big",
    )
    .await;
    assert!(!pushed);
    assert!(
        err.contains("assets/huge.bin is 50000 bytes, over the 10000-byte limit"),
        "{err}"
    );
    assert_eq!(w.head("agent/big").await, None);
    // Blobs already upstream (big.bin, 1 MiB) are not the push's: an unrelated change passes.
    ok(&work, &["reset", "-q", "--hard", "origin/trunk"]).await;
    let (pushed, err) =
        commit_and_push(&work, &[("small.txt", b"fine")], "small", "agent/small").await;
    assert!(pushed, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_over_the_spool_cap_is_refused() {
    let w = World::new(|_, c| c.spool_max_bytes = 20_000).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(
        &work,
        &[("data.bin", &noise(300_000, 9))],
        "data",
        "agent/data",
    )
    .await;
    assert!(!pushed);
    assert!(
        err.contains("the push is over the 20000 bytes the content check reads"),
        "{err}"
    );
    assert_eq!(w.head("agent/data").await, None);
    assert_eq!(w.checks("too_large"), 1);
    w.spool_is_cleaned().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn report_only_lets_the_push_land_and_says_so_in_the_audit_record() {
    let w = World::new(|cfg, _| cfg.policy.evaluate = vec![Rule::Content]).await;
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(
        &work,
        &[(".github/workflows/ci.yml", b"on: workflow_dispatch\n")],
        "ci",
        "agent/wf",
    )
    .await;
    assert!(pushed, "{err}");
    let head = ok(&work, &["rev-parse", "HEAD"]).await;
    assert_eq!(w.head("agent/wf").await.as_deref(), Some(head.as_str()));
    let rec = &w.audit(1).await[0];
    assert_eq!(rec["outcome"], "accepted", "{rec}");
    assert_eq!(rec["refs"][0]["decision"], "evaluated");
    let reason = rec["refs"][0]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("content (report-only): ")
            && reason.contains(".github/workflows/ci.yml"),
        "{reason}"
    );
    assert_eq!(w.checks("evaluated"), 1);
    assert_eq!(
        w.state
            .metrics
            .get("gitgate_policy_evaluated_total", &[("rule", "content")]),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_thin_pack_is_checked_against_the_mirror() {
    let w = World::new(|_, c| c.max_blob_bytes = Some(2 << 20)).await;
    let work = w.clone().await;
    // A small change to the 1 MiB file: git sends a delta against the upstream's copy, which the pack does not carry.
    let mut data = noise(1 << 20, 7);
    data[1000..1010].copy_from_slice(b"0123456789");
    let (pushed, err) = commit_and_push(&work, &[("big.bin", &data)], "tweak", "agent/thin").await;
    assert!(pushed, "{err}");
    let head = ok(&work, &["rev-parse", "HEAD"]).await;
    assert_eq!(w.head("agent/thin").await.as_deref(), Some(head.as_str()));
    let rec = &w.audit(1).await[0];
    assert_eq!(rec["outcome"], "accepted", "{rec}");
    let up = rec["bytes_up"].as_u64().unwrap();
    assert!(up < 64 * 1024, "{up} bytes went up: not a thin pack");
    assert_eq!(w.checks("passed"), 1);
    // Branch deletes and creates of existing commits need no pack and pass too.
    let (pushed, _, err) = git(
        &work,
        &["push", "origin", "origin/trunk:refs/heads/agent/same"],
    )
    .await;
    assert!(pushed, "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_that_cannot_be_checked_is_refused() {
    let w = World::new(|_, _| {}).await;
    // The mirror cannot be made (a file is where it would go): the check cannot run, so the push does not land.
    std::fs::create_dir_all(w.dir.path().join("mirrors/acme")).unwrap();
    std::fs::write(
        w.dir.path().join("mirrors/acme/demo.git"),
        "not a repository",
    )
    .unwrap();
    let work = w.clone().await;
    let (pushed, err) = commit_and_push(&work, &[("a", b"a")], "a", "agent/a").await;
    assert!(!pushed);
    assert!(
        err.contains(
            "the content check could not run (gitgate could not update its copy of the repository)"
        ),
        "{err}"
    );
    assert_eq!(w.head("agent/a").await, None);
    assert_eq!(w.checks("failed"), 1);
    w.spool_is_cleaned().await;
}
