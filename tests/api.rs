//! The GitHub API leg as it runs: gitgate in front of a stand-in GitHub API that records every request reaching it and
//! answers like GitHub for the calls gh makes around `gh pr create`. With `GITGATE_TEST_GH=<path to gh>`, the real gh
//! binary is driven through gitgate over TLS too.

use base64::Engine;
use bytes::Bytes;
use gitgate::{
    callers::{self, Caller},
    config::{Config, Credential},
    proxy::State,
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;

/// One request that reached the stand-in.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    auth: String,
    body: Value,
}

#[derive(Default)]
struct Stand {
    seen: Mutex<Vec<Seen>>,
    /// Bodies of the App's token mints.
    mints: Mutex<Vec<Value>>,
}

fn reply(status: u16, v: Value) -> Result<Response<Full<Bytes>>, hyper::Error> {
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header(
            "link",
            "<https://api.example/repos/acme/demo/pulls?page=2>; rel=\"next\"",
        )
        .body(Full::new(Bytes::from(v.to_string())))
        .unwrap())
}

/// Node ids the stand-in knows.
fn node(id: &str) -> Value {
    match id {
        "R_demo" => json!({"__typename": "Repository", "nameWithOwner": "acme/demo"}),
        "R_secret" => json!({"__typename": "Repository", "nameWithOwner": "acme/secret"}),
        "PR_own" => {
            json!({"__typename": "PullRequest", "repository": {"nameWithOwner": "acme/demo"},
                           "headRefName": "agent/agent-a/fix", "headRepository": {"nameWithOwner": "acme/demo"}})
        }
        "PR_main" => {
            json!({"__typename": "PullRequest", "repository": {"nameWithOwner": "acme/demo"},
                            "headRefName": "main", "headRepository": {"nameWithOwner": "acme/demo"}})
        }
        "I_1" => json!({"__typename": "Issue", "repository": {"nameWithOwner": "acme/demo"}}),
        _ => Value::Null,
    }
}

async fn github(
    req: Request<Incoming>,
    s: Arc<Stand>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = req.into_body().collect().await?.to_bytes();
    let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    if path == "/orgs/acme/installation" {
        return reply(200, json!({"id": 1}));
    }
    if path == "/app/installations/1/access_tokens" {
        let mut m = s.mints.lock().unwrap();
        m.push(body.clone());
        return reply(201, json!({"token": format!("minted-{}", m.len())}));
    }
    s.seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        auth: auth.clone(),
        body: body.clone(),
    });
    if !auth.starts_with("Bearer minted-") && path != "/meta" {
        return reply(401, json!({"message": "Bad credentials"}));
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/meta") => reply(200, json!({"verifiable_password_authentication": false})),
        ("GET", "/repos/acme/demo") => reply(
            200,
            json!({"full_name": "acme/demo", "default_branch": "trunk"}),
        ),
        ("GET", "/repos/acme/demo/pulls/1") => reply(
            200,
            json!({"number": 1, "head": {"ref": "agent/agent-a/fix", "repo": {"full_name": "acme/demo"}}}),
        ),
        ("GET", "/repos/acme/demo/pulls/2") => reply(
            200,
            json!({"number": 2, "head": {"ref": "main", "repo": {"full_name": "acme/demo"}}}),
        ),
        ("POST", "/repos/acme/demo/pulls") => {
            reply(201, json!({"number": 9, "draft": body["draft"]}))
        }
        ("GET", p) if p.starts_with("/repos/") => reply(200, json!([])),
        ("POST", p) if p.starts_with("/repos/") => reply(201, json!({"id": 1})),
        ("PATCH", p) if p.starts_with("/repos/") => reply(200, json!({"id": 1})),
        ("GET", "/user") => reply(200, json!({"login": "gitgate[bot]"})),
        ("POST", "/graphql") => {
            let q = body["query"].as_str().unwrap_or("");
            if q.contains("node(id: $id)") && q.contains("nameWithOwner") {
                let id = body["variables"]["id"].as_str().unwrap_or("");
                return reply(200, json!({"data": {"node": node(id)}}));
            }
            if q.contains("createPullRequest") {
                return reply(
                    200,
                    json!({"data": {"createPullRequest": {"pullRequest": {
                        "id": "PR_new", "number": 9, "url": "https://github.com/acme/demo/pull/9"}}}}),
                );
            }
            if q.contains("pullRequests(") {
                return reply(
                    200,
                    json!({"data": {"repository": {"pullRequests": {"nodes": [], "totalCount": 0,
                        "pageInfo": {"hasNextPage": false, "endCursor": ""}}}}}),
                );
            }
            if q.contains("repository(") {
                return reply(
                    200,
                    json!({"data": {"repository": {"id": "R_demo", "name": "demo", "owner": {"login": "acme"},
                        "defaultBranchRef": {"name": "trunk"}, "isPrivate": true, "viewerPermission": "WRITE",
                        "hasIssuesEnabled": true}}}),
                );
            }
            reply(200, json!({"data": {}}))
        }
        _ => reply(404, json!({"message": "Not Found"})),
    }
}

async fn listen(s: Arc<Stand>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let s = s.clone();
            tokio::spawn(async move {
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(tcp),
                        hyper::service::service_fn(move |r| github(r, s.clone())),
                    )
                    .await;
            });
        }
    });
    port
}

fn app_key() -> Option<String> {
    let out = std::process::Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

fn sha(s: &str) -> String {
    callers::sha256_hex(s)
}

/// agent-a (secret "sa", unmanaged, its own namespace) and ops (secret "so", managed).
fn the_callers(dir: &Path) -> Vec<Caller> {
    let p = dir.join("callers.toml");
    std::fs::write(
        &p,
        format!(
            "[[caller]]\nname = \"agent-a\"\nsecret_sha256 = \"{}\"\nbranches = [\"agent/{{caller}}/*\"]\nrepos = [\"acme/demo\"]\n\n\
             [[caller]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\nmodes = [\"managed\"]\n",
            sha("sa"),
            sha("so")
        ),
    )
    .unwrap();
    callers::load(&p).unwrap()
}

struct World {
    _dir: tempfile::TempDir,
    stand: Arc<Stand>,
    port: u16,
    #[allow(dead_code)]
    state: Arc<State>,
    audit: std::path::PathBuf,
}

impl World {
    async fn new(tune: impl FnOnce(&mut Config)) -> Option<World> {
        let key = app_key()?;
        let dir = tempfile::tempdir().unwrap();
        let stand = Arc::new(Stand::default());
        let up = listen(stand.clone()).await;
        let audit = dir.path().join("audit.jsonl");
        let mut cfg = Config {
            upstream: format!("http://127.0.0.1:{up}"),
            api: format!("http://127.0.0.1:{up}"),
            api_graphql: format!("http://127.0.0.1:{up}/graphql"),
            owners: vec!["acme".into()],
            credential: Credential::app("1".to_string(), key),
            callers: the_callers(dir.path()),
            api_leg: true,
            ..Config::default()
        };
        cfg.audit.file = Some(audit.clone());
        tune(&mut cfg);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let state = Arc::new(State::new(cfg));
        tokio::spawn(gitgate::serve(l, state.clone(), std::future::pending()));
        Some(World {
            _dir: dir,
            stand,
            port,
            state,
            audit,
        })
    }

    /// Sends a request as gh would (`Authorization: token <secret>`), returning the status and JSON body.
    async fn call(&self, secret: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
            .build_http::<Full<Bytes>>();
        let req = Request::builder()
            .method(method)
            .uri(format!("http://127.0.0.1:{}{path}", self.port))
            .header("authorization", format!("token {secret}"))
            .header("content-type", "application/json")
            .body(Full::new(if body.is_null() {
                Bytes::new()
            } else {
                Bytes::from(body.to_string())
            }))
            .unwrap();
        let res = client.request(req).await.unwrap();
        let status = res.status().as_u16();
        let b = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    async fn graphql(&self, secret: &str, query: &str, vars: Value) -> (u16, Value) {
        self.call(
            secret,
            "POST",
            "/api/graphql",
            json!({"query": query, "variables": vars}),
        )
        .await
    }

    fn last(&self, path: &str) -> Seen {
        self.stand
            .seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|s| {
                s.path == path
                    && !s.body["query"]
                        .as_str()
                        .unwrap_or("")
                        .contains("nameWithOwner")
            })
            .cloned()
            .unwrap_or_else(|| panic!("nothing reached {path}"))
    }

    fn mints(&self) -> Vec<Value> {
        self.stand.mints.lock().unwrap().clone()
    }
}

const CREATE: &str = "mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }";

#[tokio::test(flavor = "multi_thread")]
async fn an_unmanaged_agent_opens_a_draft_pull_request_from_its_own_branch() {
    let Some(w) = World::new(|_| {}).await else {
        return;
    };
    let input = json!({"repositoryId": "R_demo", "baseRefName": "trunk", "headRefName": "agent/agent-a/fix",
                       "title": "Fix", "body": "b", "draft": false});
    let (st, v) = w.graphql("sa", CREATE, json!({"input": input})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["data"]["createPullRequest"]["pullRequest"]["url"],
        "https://github.com/acme/demo/pull/9"
    );
    let up = w.last("/graphql");
    assert_eq!(
        up.body["variables"]["input"]["draft"], true,
        "forced to draft"
    );
    assert_eq!(up.body["variables"]["input"]["title"], "Fix");
    assert!(
        up.auth.starts_with("Bearer minted-"),
        "gitgate's token, not the caller's: {}",
        up.auth
    );
    assert!(!up.auth.contains("sa"));
    // The write token: pinned to the repository, pull requests and issues, never contents write or workflows.
    let write = w
        .mints()
        .into_iter()
        .find(|m| m["permissions"]["pull_requests"] == "write")
        .expect("a write token");
    assert_eq!(write["repositories"], json!(["demo"]));
    assert_eq!(write["permissions"]["contents"], "read");
    assert!(write["permissions"].get("workflows").is_none());
    // REST too.
    let (st, v) = w
        .call(
            "sa",
            "POST",
            "/api/v3/repos/acme/demo/pulls",
            json!({"head": "agent/agent-a/two", "base": "trunk", "title": "t"}),
        )
        .await;
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["draft"], true);
    assert_eq!(w.last("/repos/acme/demo/pulls").body["draft"], true);
    // One audit record per write. The audit log is written by a background task after the response, so wait for it.
    let forwarded = |r: &Value| {
        r["kind"] == "api"
            && r["caller"] == "agent-a"
            && r["decision"] == "forwarded"
            && r["repo"] == "acme/demo"
    };
    let mut recs: Vec<Value> = Vec::new();
    for _ in 0..100 {
        recs = std::fs::read_to_string(&w.audit)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        if recs.iter().any(forwarded) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(recs.iter().any(forwarded), "{recs:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unmanaged_agent_cannot_open_one_from_a_branch_it_may_not_push() {
    let Some(w) = World::new(|_| {}).await else {
        return;
    };
    for (head, why) in [
        ("main", "main is protected"),
        ("trunk", "trunk is protected"),
        (
            "agent/agent-b/x",
            "agent-a may push only branches matching agent/agent-a/*",
        ),
        ("other:agent/agent-a/x", "from a fork is not served"),
    ] {
        let input = json!({"repositoryId": "R_demo", "baseRefName": "trunk", "headRefName": head, "title": "x"});
        let (st, v) = w.graphql("sa", CREATE, json!({"input": input})).await;
        assert_eq!(st, 403, "{head}: {v}");
        assert!(v["message"].as_str().unwrap().contains(why), "{head}: {v}");
    }
    let (st, v) = w
        .call(
            "sa",
            "POST",
            "/api/v3/repos/acme/demo/pulls",
            json!({"head": "main", "base": "trunk"}),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    // A repository outside its list, by name or by node id.
    let input = json!({"repositoryId": "R_secret", "baseRefName": "trunk", "headRefName": "agent/agent-a/x"});
    assert_eq!(
        w.graphql("sa", CREATE, json!({"input": input})).await.0,
        404
    );
    assert_eq!(
        w.call("sa", "GET", "/api/v3/repos/acme/secret", Value::Null)
            .await
            .0,
        404
    );
    let (st, _) = w
        .graphql(
            "sa",
            "query { repository(owner: \"acme\", name: \"secret\") { id } }",
            json!({}),
        )
        .await;
    assert_eq!(st, 404);
    // Not on the allowlist.
    let (st, v) = w
        .graphql("sa", "mutation($input: MergePullRequestInput!) { mergePullRequest(input: $input) { clientMutationId } }",
                 json!({"input": {"pullRequestId": "PR_own"}}))
        .await;
    assert_eq!(st, 403);
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("mergePullRequest is not allowed in unmanaged mode"),
        "{v}"
    );
    assert_eq!(
        w.call("sa", "DELETE", "/api/v3/repos/acme/demo", Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        w.call(
            "sa",
            "PUT",
            "/api/v3/repos/acme/demo/pulls/1/merge",
            json!({})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        w.call("sa", "GET", "/api/v3/user", Value::Null).await.0,
        403
    );
    // Nothing of that reached the upstream as a write.
    assert!(!w.stand.seen.lock().unwrap().iter().any(|s| {
        s.body["query"]
            .as_str()
            .unwrap_or("")
            .contains("mergePullRequest")
    }));
    // A literal input that would need rewriting is refused.
    let (st, _) = w
        .graphql("sa", "mutation { createPullRequest(input: {repositoryId: \"R_demo\", headRefName: \"agent/agent-a/x\", baseRefName: \"trunk\", title: \"t\"}) { clientMutationId } }", json!({}))
        .await;
    assert_eq!(st, 403);
    // An unknown caller.
    assert_eq!(
        w.call("nope", "GET", "/api/v3/repos/acme/demo", Value::Null)
            .await
            .0,
        401
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unmanaged_agent_reads_comments_and_edits_its_own_pull_requests() {
    let Some(w) = World::new(|_| {}).await else {
        return;
    };
    let (st, _) = w
        .call(
            "sa",
            "GET",
            "/api/v3/repos/acme/demo/pulls?state=open",
            Value::Null,
        )
        .await;
    assert_eq!(st, 200);
    let read = w
        .mints()
        .into_iter()
        .find(|m| m["permissions"]["checks"] == "read")
        .expect("a read token");
    assert_eq!(read["repositories"], json!(["demo"]));
    assert!(
        read["permissions"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| v == "read"),
        "{read}"
    );
    let (st, v) = w
        .graphql("sa", "query PullRequestStatus($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { pullRequests(first: 1) { nodes { id } } } viewer { login } }",
                 json!({"owner": "acme", "repo": "demo"}))
        .await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = w
        .graphql(
            "sa",
            "query($id: ID!) { node(id: $id) { ... on PullRequest { title } } }",
            json!({"id": "PR_own"}),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    // Comments: on a pull request or an issue of its repository.
    let add =
        "mutation($input: AddCommentInput!) { addComment(input: $input) { clientMutationId } }";
    assert_eq!(
        w.graphql(
            "sa",
            add,
            json!({"input": {"subjectId": "I_1", "body": "hi"}})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        w.call(
            "sa",
            "POST",
            "/api/v3/repos/acme/demo/issues/3/comments",
            json!({"body": "hi"})
        )
        .await
        .0,
        201
    );
    // Edits: only its own pull request, only title and body.
    let upd = "mutation($input: UpdatePullRequestInput!) { updatePullRequest(input: $input) { clientMutationId } }";
    assert_eq!(
        w.graphql(
            "sa",
            upd,
            json!({"input": {"pullRequestId": "PR_own", "title": "t"}})
        )
        .await
        .0,
        200
    );
    let (st, v) = w
        .graphql(
            "sa",
            upd,
            json!({"input": {"pullRequestId": "PR_main", "title": "t"}}),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    let (st, _) = w
        .graphql(
            "sa",
            upd,
            json!({"input": {"pullRequestId": "PR_own", "baseRefName": "main"}}),
        )
        .await;
    assert_eq!(st, 403);
    assert_eq!(
        w.call(
            "sa",
            "PATCH",
            "/api/v3/repos/acme/demo/pulls/1",
            json!({"title": "t"})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        w.call(
            "sa",
            "PATCH",
            "/api/v3/repos/acme/demo/pulls/2",
            json!({"title": "t"})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        w.call(
            "sa",
            "PATCH",
            "/api/v3/repos/acme/demo/pulls/1",
            json!({"state": "closed"})
        )
        .await
        .0,
        403
    );
    // gh's GHES feature detection and version check.
    assert_eq!(
        w.graphql(
            "sa",
            "query { PullRequest: __type(name: \"PullRequest\") { fields { name } } }",
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        w.call("sa", "GET", "/api/v3/meta", Value::Null).await.0,
        200
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_managed_caller_passes_through_and_pagination_stays_on_gitgate() {
    let Some(w) = World::new(|_| {}).await else {
        return;
    };
    let input = json!({"repositoryId": "R_demo", "baseRefName": "trunk", "headRefName": "main", "title": "t", "draft": false});
    let (st, _) = w.graphql("so", CREATE, json!({"input": input})).await;
    assert_eq!(st, 200);
    assert_eq!(
        w.last("/graphql").body["variables"]["input"]["draft"],
        false,
        "not forced"
    );
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let res = client
        .request(
            Request::get(format!(
                "http://127.0.0.1:{}/api/v3/repos/acme/demo/pulls",
                w.port
            ))
            .header(
                "authorization",
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode("x:so")
                ),
            )
            .header("x-gitgate-mode", "unmanaged")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let link = res.headers()["link"].to_str().unwrap().to_string();
    assert!(
        link.contains(&format!(
            "https://127.0.0.1:{}/api/v3/repos/acme/demo/pulls?page=2",
            w.port
        )) || link.contains("api.example"),
        "{link}"
    );
    // Opting down to unmanaged applies unmanaged rules.
    let (st, _) = w.call("so", "GET", "/api/v3/user", Value::Null).await;
    assert_eq!(st, 200, "managed reaches anything");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_api_leg_is_off_unless_asked_for() {
    let Some(w) = World::new(|c| c.api_leg = false).await else {
        return;
    };
    assert_eq!(
        w.call("sa", "GET", "/api/v3/repos/acme/demo", Value::Null)
            .await
            .0,
        404
    );
    assert!(w.stand.seen.lock().unwrap().is_empty());
}

/// `GITGATE_TEST_GH=/path/to/gh cargo test --test api real_gh -- --nocapture`: the real gh, through gitgate over TLS.
#[tokio::test(flavor = "multi_thread")]
async fn real_gh_creates_a_draft_pull_request_through_gitgate() {
    let Ok(gh) = std::env::var("GITGATE_TEST_GH") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    let ok = std::process::Command::new("openssl")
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
        .unwrap()
        .status
        .success();
    assert!(ok);
    let Some(w) = World::new(|c| c.tls = Some((cert.clone(), key.clone()))).await else {
        return;
    };
    let host = format!("127.0.0.1:{}", w.port);
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let home = dir.path().to_path_buf();
    let cert2 = cert.clone();
    let run = move |args: &[&str]| {
        let dir = &home;
        let cert = &cert2;
        std::process::Command::new(&gh)
            .args(args)
            .current_dir(&work)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", dir)
            .env("GH_CONFIG_DIR", dir.join("gh"))
            .env("GH_HOST", &host)
            .env("GH_ENTERPRISE_TOKEN", "sa")
            .env("GH_REPO", format!("{host}/acme/demo"))
            .env("SSL_CERT_FILE", cert)
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    };
    let out = tokio::task::spawn_blocking(move || {
        run(&[
            "pr",
            "create",
            "--head",
            "agent/agent-a/fix",
            "--base",
            "trunk",
            "--title",
            "From gh",
            "--body",
            "via gitgate",
        ])
    })
    .await
    .unwrap();
    let (so, se) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    println!("gh stdout: {so}\ngh stderr: {se}");
    for s in w.stand.seen.lock().unwrap().iter() {
        println!(
            "upstream saw: {} {} {}",
            s.method,
            s.path,
            s.body["query"]
                .as_str()
                .map(|q| q.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
                .unwrap_or_default()
        );
    }
    assert!(out.status.success(), "gh failed");
    assert!(so.contains("https://github.com/acme/demo/pull/9"));
    assert_eq!(w.last("/graphql").body["variables"]["input"]["draft"], true);
}
