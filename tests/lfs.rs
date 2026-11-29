//! Git LFS through gitgate: a stand-in GitHub answers git (`git http-backend`), the LFS batch and locks APIs and the
//! default-branch API call, and a separate stand-in storage host keeps objects in memory. Both refuse anything without
//! the right credential. The batch API is driven over HTTP, and, when `git lfs version` works, with the real git-lfs.

use base64::Engine;
use bytes::Bytes;
use gitgate::{
    callers::from_mode_settings,
    config::{Config, Credential, Mode},
    proxy::State,
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command};

const TOKEN: &str = "upstream-token";
const OWNER: &str = "acme";
const MEDIA: &str = "application/vnd.git-lfs+json";

#[derive(Default)]
struct Stand {
    root: PathBuf,
    upstream_port: AtomicU16,
    storage_port: AtomicU16,
    /// LFS objects by oid.
    objects: Mutex<HashMap<String, Bytes>>,
    /// Tokens the stand-in App minted, with the mint request's body.
    minted: Mutex<Vec<(String, Value)>>,
    /// Each LFS API request: its path (and for a batch, its operation), the token it carried, and its objects' oids.
    lfs: Mutex<Vec<(String, String, Vec<String>)>>,
    /// Each storage request: its method and user agent.
    storage: Mutex<Vec<(String, String)>>,
}

impl Stand {
    fn token_ok(&self, t: &str) -> bool {
        t == TOKEN || self.minted.lock().unwrap().iter().any(|(m, _)| m == t)
    }

    /// The permissions the token was minted with (None for the fixed token).
    fn permissions(&self, t: &str) -> Option<Value> {
        let m = self.minted.lock().unwrap();
        m.iter()
            .find(|(x, _)| x == t)
            .map(|(_, b)| b["permissions"].clone())
    }
}

type Res = Result<Response<Full<Bytes>>, hyper::Error>;

fn reply(status: u16, ctype: &str, body: impl Into<Bytes>) -> Res {
    Ok(Response::builder()
        .status(status)
        .header("content-type", ctype)
        .body(Full::new(body.into()))
        .unwrap())
}

fn sig(oid: &str) -> String {
    format!("sig-{oid}")
}

fn presented(req: &Request<Incoming>) -> String {
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(b) = auth.strip_prefix("Basic ") {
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
    }
}

async fn upstream(req: Request<Incoming>, stand: Arc<Stand>) -> Res {
    let path = req.uri().path().to_string();
    let token = presented(&req);
    // The verify action: authorized by its own header, as the batch response gave it.
    if let Some(oid) = path.strip_prefix("/lfs-verify/") {
        let ok = req
            .headers()
            .get("x-storage-sig")
            .and_then(|v| v.to_str().ok())
            == Some(&sig(oid));
        let have = stand.objects.lock().unwrap().contains_key(oid);
        return reply(if ok && have { 200 } else { 404 }, MEDIA, "{}");
    }
    if token.split('.').count() == 3 {
        if path == format!("/orgs/{OWNER}/installation") {
            return reply(200, "application/json", r#"{"id":1}"#);
        }
        if path == "/app/installations/1/access_tokens" {
            let body: Value =
                serde_json::from_slice(&req.into_body().collect().await?.to_bytes()).unwrap();
            let mut minted = stand.minted.lock().unwrap();
            let t = format!("minted-{}", minted.len());
            minted.push((t.clone(), body));
            return reply(201, "application/json", format!(r#"{{"token":"{t}"}}"#));
        }
        return reply(401, "text/plain", "");
    }
    if !stand.token_ok(&token) {
        return reply(401, MEDIA, r#"{"message":"Bad credentials"}"#);
    }
    if path.starts_with("/repos/") {
        return reply(200, "application/json", r#"{"default_branch":"trunk"}"#);
    }
    if let Some(rest) = path
        .split_once(".git/info/lfs/")
        .map(|(_, r)| r.to_string())
    {
        let method = req.method().clone();
        let body: Value = serde_json::from_slice(&req.into_body().collect().await?.to_bytes())
            .unwrap_or_default();
        if rest == "objects/batch" {
            return batch(&stand, body, token);
        }
        stand
            .lfs
            .lock()
            .unwrap()
            .push((format!("{method} {rest}"), token, vec![]));
        let lock = json!({ "id": "7", "path": "big.bin", "locked_at": "2026-11-29T10:00:00Z", "owner": { "name": "gitgate" } });
        return match (method.as_str(), rest.as_str()) {
            ("GET", "locks") => reply(200, MEDIA, json!({ "locks": [lock] }).to_string()),
            ("POST", "locks") => reply(201, MEDIA, json!({ "lock": lock }).to_string()),
            ("POST", "locks/verify") => reply(200, MEDIA, r#"{"ours":[],"theirs":[]}"#),
            ("POST", _) if rest.ends_with("/unlock") => {
                reply(200, MEDIA, json!({ "lock": lock }).to_string())
            }
            _ => reply(404, MEDIA, r#"{"message":"no such thing"}"#),
        };
    }
    http_backend(req, &stand.root).await
}

fn batch(stand: &Stand, body: Value, token: String) -> Res {
    let op = body["operation"].as_str().unwrap_or("").to_string();
    let objects = body["objects"].as_array().cloned().unwrap_or_default();
    let oids: Vec<String> = objects
        .iter()
        .map(|o| o["oid"].as_str().unwrap_or("").to_string())
        .collect();
    stand
        .lfs
        .lock()
        .unwrap()
        .push((format!("batch {op}"), token, oids));
    let (up, st) = (
        stand.upstream_port.load(Relaxed),
        stand.storage_port.load(Relaxed),
    );
    let have = stand.objects.lock().unwrap();
    let out: Vec<Value> = objects
        .iter()
        .map(|o| {
            let oid = o["oid"].as_str().unwrap_or("");
            let size = &o["size"];
            let header = json!({ "X-Storage-Sig": sig(oid) });
            let href = format!("http://127.0.0.1:{st}/obj/{oid}");
            match (op.as_str(), have.contains_key(oid)) {
                ("upload", true) => json!({ "oid": oid, "size": size }),
                ("upload", false) => json!({ "oid": oid, "size": size, "authenticated": true, "actions": {
                    "upload": { "href": href, "header": header, "expires_in": 3600 },
                    "verify": { "href": format!("http://127.0.0.1:{up}/lfs-verify/{oid}"), "header": header, "expires_in": 3600 },
                }}),
                (_, true) => json!({ "oid": oid, "size": size, "authenticated": true, "actions": {
                    "download": { "href": href, "header": header, "expires_in": 3600 },
                }}),
                (_, false) => json!({ "oid": oid, "size": size, "error": { "code": 404, "message": "Object does not exist" } }),
            }
        })
        .collect();
    reply(
        200,
        MEDIA,
        json!({ "transfer": "basic", "objects": out, "hash_algo": "sha256" }).to_string(),
    )
}

/// The storage host: objects by oid, each request authorized by the header its batch response carried.
async fn storage(req: Request<Incoming>, stand: Arc<Stand>) -> Res {
    let ua = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    stand
        .storage
        .lock()
        .unwrap()
        .push((req.method().to_string(), ua));
    let Some(oid) = req.uri().path().strip_prefix("/obj/").map(String::from) else {
        return reply(404, "text/plain", "");
    };
    if req
        .headers()
        .get("x-storage-sig")
        .and_then(|v| v.to_str().ok())
        != Some(&sig(&oid))
    {
        return reply(403, "text/plain", "bad signature");
    }
    match req.method().as_str() {
        "PUT" => {
            let body = req.into_body().collect().await?.to_bytes();
            stand.objects.lock().unwrap().insert(oid, body);
            reply(200, "text/plain", "")
        }
        "GET" => match stand.objects.lock().unwrap().get(&oid) {
            Some(b) => reply(200, "application/octet-stream", b.clone()),
            None => reply(404, "text/plain", ""),
        },
        _ => reply(405, "text/plain", ""),
    }
}

async fn http_backend(req: Request<Incoming>, root: &Path) -> Res {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().to_string();
    let h = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let (ctype, proto) = (h("content-type"), h("git-protocol"));
    let body = req.into_body().collect().await?.to_bytes();
    let mut child = Command::new("git")
        .arg("http-backend")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("GIT_PROJECT_ROOT", root)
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
    Fut: std::future::Future<Output = Res> + Send + 'static,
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

/// git with a configuration of its own (`gitconfig` in `home`), so git-lfs's filters never touch the user's.
async fn git(home: &Path, cwd: &Path, args: &[&str]) -> (bool, String) {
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
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_PUSH_LOCKS_VERIFY", "0")
        .output()
        .await
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn sha(s: &str) -> String {
    gitgate::callers::sha256_hex(s)
}

struct World {
    dir: tempfile::TempDir,
    port: u16,
    stand: Arc<Stand>,
    state: Arc<State>,
}

impl World {
    async fn new(tune: impl FnOnce(&mut Config, &Path)) -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("upstream");
        let bare = root.join(OWNER).join("demo.git");
        std::fs::create_dir_all(&bare).unwrap();
        let home = dir.path();
        assert!(
            git(home, &bare, &["init", "-q", "--bare", "-b", "trunk"])
                .await
                .0
        );
        let seed = dir.path().join("seed");
        std::fs::create_dir_all(&seed).unwrap();
        assert!(git(home, &seed, &["init", "-q", "-b", "trunk"]).await.0);
        assert!(
            git(home, &seed, &["commit", "-q", "--allow-empty", "-m", "one"])
                .await
                .0
        );
        assert!(
            git(
                home,
                &seed,
                &["push", "-q", bare.to_str().unwrap(), "trunk"]
            )
            .await
            .0
        );
        let stand = Arc::new(Stand {
            root,
            ..Default::default()
        });
        let s = stand.clone();
        let up = listen(move |req| upstream(req, s.clone())).await;
        let s = stand.clone();
        let st = listen(move |req| storage(req, s.clone())).await;
        stand.upstream_port.store(up, Relaxed);
        stand.storage_port.store(st, Relaxed);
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
            user_agent: "Mozilla/5.0".into(),
            upstream_timeout: Duration::from_secs(60),
            ..Config::default()
        };
        tune(&mut cfg, dir.path());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let state = Arc::new(State::new(cfg));
        tokio::spawn(gitgate::serve(l, state.clone(), std::future::pending()));
        World {
            dir,
            port,
            stand,
            state,
        }
    }

    fn url(&self, mode: &str) -> String {
        format!("http://127.0.0.1:{}/{mode}/{OWNER}/demo.git", self.port)
    }

    /// An HTTP request to gitgate (or to any URL), as `secret`'s caller when given.
    async fn send(
        &self,
        method: &str,
        url: &str,
        secret: Option<&str>,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> (u16, Value, String) {
        let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .build_http::<Full<Bytes>>();
        let mut req = Request::builder().method(method).uri(url);
        if let Some(s) = secret {
            let b = base64::engine::general_purpose::STANDARD.encode(format!("x:{s}"));
            req = req.header("authorization", format!("Basic {b}"));
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = client
            .request(req.body(Full::new(body.into())).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        let ctype = res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, v, ctype)
    }

    async fn batch(
        &self,
        mode: &str,
        secret: Option<&str>,
        op: &str,
        objects: &[(&str, u64)],
    ) -> (u16, Value) {
        let objects: Vec<Value> = objects
            .iter()
            .map(|(oid, size)| json!({ "oid": oid, "size": size }))
            .collect();
        let body = json!({ "operation": op, "transfers": ["basic"], "objects": objects, "hash_algo": "sha256" });
        let (status, v, ctype) = self
            .send(
                "POST",
                &format!("{}/info/lfs/objects/batch", self.url(mode)),
                secret,
                &[("content-type", MEDIA), ("accept", MEDIA)],
                body.to_string(),
            )
            .await;
        assert!(ctype.starts_with(MEDIA) || status >= 400, "{ctype}");
        (status, v)
    }
}

fn oid(s: &str) -> String {
    sha(s)
}

/// The audit records in `path`, waiting (briefly) until there are at least `n`.
async fn audit(path: &Path, n: usize) -> Vec<Value> {
    for _ in 0..100 {
        let lines: Vec<Value> = std::fs::read_to_string(path)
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

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_goes_upstream_with_gitgates_credential_and_its_actions_pass_through() {
    let w = World::new(|_, _| {}).await;
    let a = oid("a");
    let (status, v) = w.batch("unmanaged", None, "upload", &[(&a, 1)]).await;
    assert_eq!(status, 200, "{v}");
    let up = &v["objects"][0]["actions"]["upload"];
    // Untouched: the client talks to the storage host itself.
    let st = w.stand.storage_port.load(Relaxed);
    assert_eq!(up["href"], format!("http://127.0.0.1:{st}/obj/{a}"));
    assert_eq!(up["header"]["X-Storage-Sig"], format!("sig-{a}"));
    let (s, _, _) = w
        .send(
            "PUT",
            up["href"].as_str().unwrap(),
            None,
            &[("x-storage-sig", &format!("sig-{a}"))],
            "a",
        )
        .await;
    assert_eq!(s, 200);
    let (status, v) = w.batch("unmanaged", None, "download", &[(&a, 1)]).await;
    assert_eq!(status, 200, "{v}");
    assert!(
        v["objects"][0]["actions"]["download"]["href"].is_string(),
        "{v}"
    );
    let lfs = w.stand.lfs.lock().unwrap().clone();
    assert_eq!(lfs.len(), 2);
    assert!(lfs.iter().all(|(_, t, _)| t == TOKEN), "{lfs:?}");
    let m = w.state.metrics.render();
    for op in ["upload", "download"] {
        assert!(
            m.contains(&format!(
                "gitgate_lfs_batches_total{{mode=\"unmanaged\",operation=\"{op}\",decision=\"forwarded\"}} 1"
            )),
            "{m}"
        );
    }
    // Not a batch request.
    let (s, v, _) = w
        .send(
            "POST",
            &format!("{}/info/lfs/objects/batch", w.url("unmanaged")),
            None,
            &[("content-type", MEDIA)],
            r#"{"operation":"delete","objects":[]}"#,
        )
        .await;
    assert_eq!(s, 422, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("download or upload")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lfs_requests_are_admitted_like_git() {
    let w = World::new(|c, _| {
        c.callers = from_mode_settings(vec![], Some("m"), vec![], Some("u"));
        c.unmanaged_repos = vec!["acme/other".into()];
    })
    .await;
    let a = oid("a");
    // Nobody: 401 and a prompt.
    let (s, _) = w.batch("unmanaged", None, "download", &[(&a, 1)]).await;
    assert_eq!(s, 401);
    // An unmanaged caller may not use managed mode.
    let (s, _) = w.batch("managed", Some("u"), "download", &[(&a, 1)]).await;
    assert_eq!(s, 403);
    // The repository is not in the unmanaged allowlist.
    let (s, _) = w
        .batch("unmanaged", Some("u"), "download", &[(&a, 1)])
        .await;
    assert_eq!(s, 404);
    let (s, v) = w.batch("managed", Some("m"), "download", &[(&a, 1)]).await;
    assert_eq!(s, 200, "{v}");
    // Another owner is not served at all.
    let (s, _, _) = w
        .send(
            "POST",
            &format!(
                "http://127.0.0.1:{}/managed/evil/demo.git/info/lfs/objects/batch",
                w.port
            ),
            Some("m"),
            &[("content-type", MEDIA)],
            "{}",
        )
        .await;
    assert_eq!(s, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_unmanaged_upload_is_refused_per_object_and_audited() {
    let w = World::new(|c, dir| {
        c.lfs.max_object_bytes = Some(100);
        c.audit.file = Some(dir.join("audit.jsonl"));
    })
    .await;
    let (small, big) = (oid("small"), oid("big"));
    let (s, v) = w
        .batch("unmanaged", None, "upload", &[(&small, 100), (&big, 101)])
        .await;
    assert_eq!(s, 200, "{v}");
    let objects = v["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 2, "{v}");
    let by = |o: &str| objects.iter().find(|x| x["oid"] == o).unwrap();
    assert!(by(&small)["actions"]["upload"]["href"].is_string(), "{v}");
    assert_eq!(by(&big)["error"]["code"], 422);
    let msg = by(&big)["error"]["message"].as_str().unwrap();
    assert!(msg.contains("over the 100-byte limit"), "{msg}");
    // Only the small one went upstream.
    let lfs = w.stand.lfs.lock().unwrap().clone();
    assert_eq!(lfs[0].2, vec![small.clone()]);
    // All of them too large: nothing goes upstream.
    let (s, v) = w.batch("unmanaged", None, "upload", &[(&big, 101)]).await;
    assert_eq!(
        (s, v["objects"][0]["error"]["code"].as_u64()),
        (200, Some(422))
    );
    assert_eq!(w.stand.lfs.lock().unwrap().len(), 1);
    // Managed is not held to it; downloads are never held to it.
    let (s, v) = w.batch("managed", None, "upload", &[(&big, 101)]).await;
    assert!(s == 200 && v["objects"][0]["actions"].is_object(), "{v}");
    let (s, _) = w.batch("unmanaged", None, "download", &[(&big, 101)]).await;
    assert_eq!(s, 200);
    let recs = audit(&w.dir.path().join("audit.jsonl"), 3).await;
    assert_eq!(recs.len(), 3, "uploads only: {recs:?}");
    let r = &recs[0];
    assert_eq!(
        (
            r["kind"].as_str(),
            r["operation"].as_str(),
            r["objects"].as_u64(),
            r["bytes"].as_u64()
        ),
        (Some("lfs_batch"), Some("upload"), Some(2), Some(201))
    );
    assert_eq!(
        (
            r["refused"].as_u64(),
            r["decision"].as_str(),
            r["status"].as_u64(),
            r["caller"].as_str()
        ),
        (Some(1), Some("partial"), Some(200), Some("managed"))
    );
    assert_eq!(recs[1]["decision"], "refused");
    assert_eq!(
        (recs[2]["mode"].as_str(), recs[2]["decision"].as_str()),
        (Some("managed"), Some("forwarded"))
    );
    let m = w.state.metrics.render();
    for d in ["partial", "refused"] {
        assert!(
            m.contains(&format!(
                "{{mode=\"unmanaged\",operation=\"upload\",decision=\"{d}\"}} 1"
            )),
            "{m}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unmanaged_uploads_can_be_switched_off() {
    let w = World::new(|c, _| c.lfs.unmanaged_upload = false).await;
    let a = oid("a");
    let (s, v) = w.batch("unmanaged", None, "upload", &[(&a, 1)]).await;
    assert_eq!(s, 403, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("GITGATE_UNMANAGED_LFS_UPLOAD"),
        "{v}"
    );
    assert!(w.stand.lfs.lock().unwrap().is_empty());
    let (s, _) = w.batch("unmanaged", None, "download", &[(&a, 1)]).await;
    assert_eq!(s, 200);
    let (s, _) = w.batch("managed", None, "upload", &[(&a, 1)]).await;
    assert_eq!(s, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_locks_api_is_forwarded_with_a_push_token() {
    let w = World::new(|c, dir| {
        let p = dir.join("callers.toml");
        std::fs::write(
            &p,
            format!(
                "[[caller]]\nname = \"ro\"\nsecret_sha256 = \"{}\"\nread_only = true\n",
                sha("ro")
            ),
        )
        .unwrap();
        c.callers.extend(gitgate::callers::load(&p).unwrap());
    })
    .await;
    let base = format!("{}/info/lfs", w.url("unmanaged"));
    let ct = [("content-type", MEDIA), ("accept", MEDIA)];
    let (s, v, _) = w
        .send(
            "GET",
            &format!("{base}/locks?path=big.bin&limit=10"),
            None,
            &ct,
            "",
        )
        .await;
    assert_eq!((s, v["locks"][0]["id"].as_str()), (200, Some("7")), "{v}");
    let (s, v, _) = w
        .send(
            "POST",
            &format!("{base}/locks"),
            None,
            &ct,
            r#"{"path":"big.bin"}"#,
        )
        .await;
    assert_eq!(s, 201, "{v}");
    let (s, _, _) = w
        .send("POST", &format!("{base}/locks/verify"), None, &ct, "{}")
        .await;
    assert_eq!(s, 200);
    let (s, _, _) = w
        .send("POST", &format!("{base}/locks/7/unlock"), None, &ct, "{}")
        .await;
    assert_eq!(s, 200);
    let seen: Vec<String> = w
        .stand
        .lfs
        .lock()
        .unwrap()
        .iter()
        .map(|(p, _, _)| p.clone())
        .collect();
    assert_eq!(
        seen,
        [
            "GET locks",
            "POST locks",
            "POST locks/verify",
            "POST locks/7/unlock"
        ]
    );
    // A read-only caller lists and verifies, but neither locks nor unlocks.
    let (s, _, _) = w
        .send("GET", &format!("{base}/locks"), Some("ro"), &ct, "")
        .await;
    assert_eq!(s, 200);
    let (s, v, _) = w
        .send("POST", &format!("{base}/locks"), Some("ro"), &ct, "{}")
        .await;
    assert_eq!(s, 403, "{v}");
    let a = oid("a");
    let (s, _) = w.batch("unmanaged", Some("ro"), "upload", &[(&a, 1)]).await;
    assert_eq!(s, 403);
    let (s, _) = w
        .batch("unmanaged", Some("ro"), "download", &[(&a, 1)])
        .await;
    assert_eq!(s, 200);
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

#[tokio::test(flavor = "multi_thread")]
async fn downloads_take_a_fetch_token_and_uploads_and_locks_a_push_token() {
    let Some(key) = app_key() else { return };
    let w = World::new(|c, _| c.credential = Credential::app("1", key)).await;
    let a = oid("a");
    let ct = [("content-type", MEDIA)];
    w.batch("unmanaged", None, "download", &[(&a, 1)]).await;
    w.batch("unmanaged", None, "upload", &[(&a, 1)]).await;
    w.batch("managed", None, "upload", &[(&a, 1)]).await;
    w.send(
        "POST",
        &format!("{}/info/lfs/locks/verify", w.url("unmanaged")),
        None,
        &ct,
        "{}",
    )
    .await;
    let lfs = w.stand.lfs.lock().unwrap().clone();
    let perms: Vec<Option<Value>> = lfs.iter().map(|(_, t, _)| w.stand.permissions(t)).collect();
    assert_eq!(
        perms[0],
        Some(json!({ "contents": "read", "metadata": "read" }))
    );
    assert_eq!(
        perms[1],
        Some(json!({ "contents": "write", "metadata": "read" }))
    );
    // Managed with no permissions configured: everything the installation has.
    assert_eq!(perms[2], Some(Value::Null));
    assert_eq!(perms[3], perms[1], "locks take the unmanaged push token");
}

#[tokio::test(flavor = "multi_thread")]
async fn proxied_transfers_go_through_gitgate_only() {
    let w = World::new(|c, dir| {
        c.lfs.proxy_transfers = true;
        let p = dir.join("callers.toml");
        std::fs::write(
            &p,
            format!(
                "[[caller]]\nname = \"agent-a\"\nsecret_sha256 = \"{}\"\n\n[[caller]]\nname = \"agent-b\"\nsecret_sha256 = \"{}\"\n",
                sha("sa"),
                sha("sb")
            ),
        )
        .unwrap();
        c.callers = gitgate::callers::load(&p).unwrap();
    })
    .await;
    let body = Bytes::from_static(b"hello, large file");
    let a = sha("hello, large file");
    let size = body.len() as u64;
    let (s, v) = w
        .batch("unmanaged", Some("sa"), "upload", &[(&a, size)])
        .await;
    assert_eq!(s, 200, "{v}");
    let actions = &v["objects"][0]["actions"];
    let gate = format!("http://127.0.0.1:{}/lfs-transfer/", w.port);
    for act in ["upload", "verify"] {
        let href = actions[act]["href"].as_str().unwrap();
        let id = href.strip_prefix(&gate).unwrap_or_else(|| panic!("{href}"));
        assert_eq!(id.len(), 32);
        // The storage's own authorization stays in gitgate; the caller's goes with the URL.
        assert!(actions[act]["header"].get("X-Storage-Sig").is_none(), "{v}");
        assert!(
            actions[act]["header"]["Authorization"]
                .as_str()
                .unwrap()
                .starts_with("Basic ")
        );
    }
    let auth = actions["upload"]["header"]["Authorization"]
        .as_str()
        .unwrap()
        .to_string();
    let up = actions["upload"]["href"].as_str().unwrap().to_string();
    // Another caller cannot use it, nor the wrong method, nor a size other than the batch named.
    let (s, _, _) = w.send("PUT", &up, Some("sb"), &[], body.clone()).await;
    assert_eq!(s, 403);
    let (s, _, _) = w.send("GET", &up, Some("sa"), &[], "").await;
    assert_eq!(s, 405);
    let (s, v2, _) = w.send("PUT", &up, Some("sa"), &[], "short").await;
    assert_eq!(s, 400, "{v2}");
    assert!(w.stand.storage.lock().unwrap().is_empty());
    let (s, _, _) = w
        .send(
            "PUT",
            &up,
            None,
            &[
                ("authorization", &auth),
                ("content-type", "application/octet-stream"),
            ],
            body.clone(),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(w.stand.objects.lock().unwrap().get(&a), Some(&body));
    let (s, _, _) = w
        .send(
            "POST",
            actions["verify"]["href"].as_str().unwrap(),
            Some("sa"),
            &[("content-type", MEDIA)],
            format!(r#"{{"oid":"{a}","size":{size}}}"#),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = w
        .batch("unmanaged", Some("sb"), "download", &[(&a, size)])
        .await;
    assert_eq!(s, 200, "{v}");
    let down = v["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(down.starts_with(&gate), "{down}");
    let (s, got, _) = w.send("GET", &down, Some("sb"), &[], "").await;
    assert_eq!((s, got.as_str()), (200, Some("hello, large file")));
    let (s, _, _) = w
        .send(
            "GET",
            &format!("{gate}00000000000000000000000000000000"),
            Some("sb"),
            &[],
            "",
        )
        .await;
    assert_eq!(s, 404);
    // The storage host saw gitgate alone: one upload, one download.
    let storage = w.stand.storage.lock().unwrap().clone();
    assert_eq!(
        storage.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>(),
        ["PUT", "GET"]
    );
    let m = w.state.metrics.render();
    assert!(
        m.contains("gitgate_lfs_transfers_total{action=\"upload\"} 1"),
        "{m}"
    );
}

/// git-lfs works on this machine.
async fn have_git_lfs() -> bool {
    Command::new("git")
        .args(["lfs", "version"])
        .output()
        .await
        .is_ok_and(|o| o.status.success())
}

/// Clones `url`, adds an LFS-tracked file of `size` bytes, and pushes a branch; then clones again and reads it back.
async fn lfs_round_trip(
    w: &World,
    url: &str,
    size: usize,
    branch: &str,
) -> (bool, String, Option<Vec<u8>>) {
    let home = w.dir.path().join(format!("home-{branch}"));
    std::fs::create_dir_all(&home).unwrap();
    let (ok, out) = git(&home, &home, &["lfs", "install", "--skip-repo"]).await;
    assert!(ok, "{out}");
    let work = home.join("work");
    let (ok, out) = git(&home, &home, &["clone", "-q", url, "work"]).await;
    assert!(ok, "clone: {out}");
    assert!(git(&home, &work, &["lfs", "track", "*.bin"]).await.0);
    let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    std::fs::write(work.join("big.bin"), &content).unwrap();
    assert!(
        git(&home, &work, &["add", ".gitattributes", "big.bin"])
            .await
            .0
    );
    assert!(git(&home, &work, &["commit", "-q", "-m", "lfs"]).await.0);
    let (ok, out) = git(&home, &work, &["push", "origin", &format!("HEAD:{branch}")]).await;
    if !ok {
        return (false, out, None);
    }
    let (ok, out2) = git(&home, &home, &["clone", "-q", "-b", branch, url, "back"]).await;
    assert!(ok, "clone back: {out2}");
    (
        true,
        out,
        std::fs::read(home.join("back").join("big.bin")).ok(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn git_lfs_pushes_and_clones_through_gitgate() {
    if !have_git_lfs().await {
        eprintln!("git-lfs is not installed: skipped");
        return;
    }
    let w = World::new(|c, _| c.lfs.max_object_bytes = Some(4096)).await;
    let (ok, out, back) = lfs_round_trip(&w, &w.url("unmanaged"), 3000, "agent/lfs").await;
    assert!(ok, "push: {out}");
    let want: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        back.as_deref(),
        Some(&want[..]),
        "the clone has the object, not a pointer"
    );
    assert_eq!(w.stand.objects.lock().unwrap().len(), 1);
    // The client went to the storage host itself.
    assert!(
        w.stand
            .storage
            .lock()
            .unwrap()
            .iter()
            .any(|(_, ua)| ua.starts_with("git-lfs/"))
    );
    // Too large: refused, and git-lfs says why.
    let (ok, out, _) = lfs_round_trip(&w, &w.url("unmanaged"), 5000, "agent/big").await;
    assert!(!ok, "{out}");
    assert!(out.contains("over the 4096-byte limit"), "{out}");
    assert_eq!(w.stand.objects.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn git_lfs_with_proxied_transfers_never_reaches_the_storage_host() {
    if !have_git_lfs().await {
        eprintln!("git-lfs is not installed: skipped");
        return;
    }
    let w = World::new(|c, _| c.lfs.proxy_transfers = true).await;
    let (ok, out, back) = lfs_round_trip(&w, &w.url("unmanaged"), 70_000, "agent/proxied").await;
    assert!(ok, "push: {out}");
    let want: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    assert_eq!(back.as_deref(), Some(&want[..]));
    let storage = w.stand.storage.lock().unwrap().clone();
    assert!(!storage.is_empty());
    // Every storage request came from gitgate (which sends no git-lfs user agent), none from the client.
    assert!(
        storage.iter().all(|(_, ua)| !ua.starts_with("git-lfs/")),
        "{storage:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn git_lfs_shows_why_uploads_are_switched_off() {
    if !have_git_lfs().await {
        eprintln!("git-lfs is not installed: skipped");
        return;
    }
    let w = World::new(|c, _| c.lfs.unmanaged_upload = false).await;
    let (ok, out, _) = lfs_round_trip(&w, &w.url("unmanaged"), 100, "agent/off").await;
    assert!(!ok, "{out}");
    assert!(out.contains("GITGATE_UNMANAGED_LFS_UPLOAD"), "{out}");
}
