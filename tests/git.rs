//! gitgate as it runs, with real git: a local `git http-backend` stands in for GitHub (and a stand-in API names the default
//! branch). The stand-in refuses anything without gitgate's token, so every push that lands went through gitgate.

use bytes::Bytes;
use gitgate::{
    config::{Access, Config, Credential, Mode},
    pkt::Policy,
    proxy::State,
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{path::Path, process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command};

const TOKEN: &str = "upstream-token";
const OWNER: &str = "acme";

async fn upstream(
    req: Request<Incoming>,
    root: Arc<std::path::PathBuf>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let expect_basic = format!(
        "Basic {}",
        base64_encode(&format!("x-access-token:{TOKEN}"))
    );
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if auth != expect_basic && auth != format!("Bearer {TOKEN}") {
        return Ok(Response::builder()
            .status(401)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    let path = req.uri().path().to_string();
    if path.starts_with("/repos/") {
        return Ok(Response::new(Full::new(Bytes::from(
            r#"{"default_branch":"trunk"}"#,
        ))));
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

fn base64_encode(s: &str) -> String {
    use base64::Engine;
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
}

impl World {
    async fn new(tune: impl FnOnce(&mut Config)) -> World {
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
        let r = Arc::new(root.clone());
        let up = listen(move |req| upstream(req, r.clone())).await;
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
            managed: Access {
                from: vec!["127.0.0.1/32".parse().unwrap()],
                secret: None,
            },
            unmanaged: Access::default(),
            trusted_proxies: vec![],
            policy: Policy::default(),
            user_agent: "Mozilla/5.0".into(),
            max_command_bytes: 1 << 20,
            upstream_timeout: Duration::from_secs(60),
            log_json: false,
        };
        tune(&mut cfg);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(gitgate::serve(
            l,
            Arc::new(State::new(cfg)),
            std::future::pending(),
        ));
        World {
            _dir: dir,
            root,
            port,
            upstream_port: up,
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
        assert!(
            git(work.path(), &["commit", "-q", "--allow-empty", "-m", "two"])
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
        c.managed = Access {
            from: vec![],
            secret: Some("m-secret".into()),
        };
        c.unmanaged = Access {
            from: vec![],
            secret: Some("u-secret".into()),
        };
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
    let w = World::new(|_| {}).await;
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
    let direct = w.url("managed").replace(
        &format!(":{}/managed", w.port),
        &format!(":{}", w.upstream_port),
    );
    for (name, url) in [("direct ", direct), ("gitgate", w.url("managed"))] {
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
