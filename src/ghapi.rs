//! The GitHub API leg: a narrow, policy-checked pass-through of GitHub's REST and GraphQL APIs, so an agent whose git goes
//! through gitgate can also run stock `gh` (open a draft pull request, comment, read checks) with no GitHub token of its
//! own, as the same caller and in the same mode.
//!
//! `gh` treats any `GH_HOST` but github.com as GitHub Enterprise Server: REST under `https://<host>/api/v3/`, GraphQL at
//! `https://<host>/api/graphql`, its token sent as `Authorization: token <value>`. gitgate serves exactly those paths
//! (`GITGATE_API_LEG=true`), takes the token as the caller's secret, and forwards what the caller's mode allows with a
//! token of its own:
//!
//! - **unmanaged**: reads of the repositories the caller may reach, with a read-only token pinned to the repository; and a
//!   short list of writes with a token that can write pull requests and issues but never contents or workflows: create a
//!   pull request (forced to draft, its head a branch the caller may push), comment, edit the title and body of (and add
//!   labels, assignees or reviewers to) a pull request whose head the caller may push.
//! - **managed**: everything, with the managed push token, within the caller's repository allowlist where a request names a
//!   repository.

use crate::{
    audit,
    callers::Caller,
    config::{Config, Mode},
    pkt::{self, Command, Pusher, Rule},
    proxy::{State, client_ip, presented, repo_allowed},
    upstream::{Body, Minted, Purpose, Want, full},
};
use bytes::Bytes;
use graphql_parser::query as gql;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, body::Incoming, header};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

/// Whether gitgate serves this path on the API leg.
pub fn is_api(path: &str) -> bool {
    path == "/api/graphql" || path == "/api/v3" || path.starts_with("/api/v3/")
}

/// The most a request body may be (GraphQL documents and REST JSON are small).
const MAX_BODY: usize = 1 << 20;

/// Read access for an unmanaged caller, pinned to one repository.
pub fn default_read() -> Value {
    json!({"contents":"read","metadata":"read","pull_requests":"read","issues":"read","checks":"read","statuses":"read","actions":"read"})
}

/// Write access for an unmanaged caller's allowed writes, pinned to one repository: never contents, never workflows.
pub fn default_write() -> Value {
    json!({"pull_requests":"write","issues":"write","contents":"read","metadata":"read"})
}

fn meta_only() -> Value {
    json!({"metadata":"read"})
}

/// What a node id names, as far as the policy cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub typename: String,
    /// `owner/name` of the repository it belongs to (or is).
    pub repo: Option<String>,
    /// For a pull request: its head branch and the head's repository.
    pub head_ref: Option<String>,
    pub head_repo: Option<String>,
}

/// The API leg's own state: node ids already resolved.
#[derive(Default)]
pub struct Leg {
    nodes: Mutex<HashMap<String, (Node, Instant)>>,
}

// ---- GraphQL analysis -------------------------------------------------------------------------------------------------

/// The kind of one GraphQL operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Query,
    Mutation,
    Subscription,
}

/// A top-level field of an operation and its arguments, with variables substituted.
#[derive(Debug, Clone, PartialEq)]
pub struct TopField {
    pub name: String,
    pub args: HashMap<String, Arg>,
}

/// An argument: a variable (named, with its value) or a literal.
#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Var(String, Value),
    Literal(Value),
}

impl Arg {
    pub fn value(&self) -> &Value {
        match self {
            Arg::Var(_, v) | Arg::Literal(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Op {
    pub kind: OpKind,
    pub name: Option<String>,
    pub fields: Vec<TopField>,
}

fn literal<'a>(v: &gql::Value<'a, &'a str>, vars: &Value) -> Value {
    match v {
        gql::Value::Variable(n) => vars.get(*n).cloned().unwrap_or(Value::Null),
        gql::Value::Int(i) => i.as_i64().map(Value::from).unwrap_or(Value::Null),
        gql::Value::Float(f) => json!(f),
        gql::Value::String(s) => Value::String(s.clone()),
        gql::Value::Boolean(b) => Value::Bool(*b),
        gql::Value::Null => Value::Null,
        gql::Value::Enum(e) => Value::String(e.to_string()),
        gql::Value::List(l) => Value::Array(l.iter().map(|x| literal(x, vars)).collect()),
        gql::Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.to_string(), literal(x, vars)))
                .collect(),
        ),
    }
}

fn top_fields<'a>(
    set: &gql::SelectionSet<'a, &'a str>,
    fragments: &HashMap<&'a str, &gql::FragmentDefinition<'a, &'a str>>,
    vars: &Value,
    depth: usize,
    out: &mut Vec<TopField>,
) -> Result<(), String> {
    if depth > 8 {
        return Err("fragments nested too deep".into());
    }
    for s in &set.items {
        match s {
            gql::Selection::Field(f) => out.push(TopField {
                name: f.name.to_string(),
                args: f
                    .arguments
                    .iter()
                    .map(|(k, v)| {
                        let a = match v {
                            gql::Value::Variable(n) => Arg::Var(n.to_string(), literal(v, vars)),
                            _ => Arg::Literal(literal(v, vars)),
                        };
                        (k.to_string(), a)
                    })
                    .collect(),
            }),
            gql::Selection::FragmentSpread(sp) => {
                let f = fragments
                    .get(sp.fragment_name)
                    .ok_or_else(|| format!("unknown fragment {}", sp.fragment_name))?;
                top_fields(&f.selection_set, fragments, vars, depth + 1, out)?;
            }
            gql::Selection::InlineFragment(i) => {
                top_fields(&i.selection_set, fragments, vars, depth + 1, out)?
            }
        }
    }
    Ok(())
}

/// Every operation of a GraphQL document with its top-level fields (fragments expanded, variables substituted).
pub fn analyze(query: &str, vars: &Value) -> Result<Vec<Op>, String> {
    let doc =
        gql::parse_query::<&str>(query).map_err(|e| format!("not a GraphQL document: {e}"))?;
    let mut fragments = HashMap::new();
    for d in &doc.definitions {
        if let gql::Definition::Fragment(f) = d {
            fragments.insert(f.name, f);
        }
    }
    let mut ops = vec![];
    for d in &doc.definitions {
        let gql::Definition::Operation(o) = d else {
            continue;
        };
        let (kind, name, set) = match o {
            gql::OperationDefinition::SelectionSet(s) => (OpKind::Query, None, s),
            gql::OperationDefinition::Query(q) => (OpKind::Query, q.name, &q.selection_set),
            gql::OperationDefinition::Mutation(m) => (OpKind::Mutation, m.name, &m.selection_set),
            gql::OperationDefinition::Subscription(s) => {
                (OpKind::Subscription, s.name, &s.selection_set)
            }
        };
        let mut fields = vec![];
        top_fields(set, &fragments, vars, 0, &mut fields)?;
        ops.push(Op {
            kind,
            name: name.map(String::from),
            fields,
        });
    }
    if ops.is_empty() {
        return Err("no operation in the document".into());
    }
    Ok(ops)
}

// ---- Responses ----------------------------------------------------------------------------------------------------------

const DOCS: &str = "https://gitgate.ailio.dev";

/// An answer gh prints: `message` for REST, `errors` for GraphQL.
fn refuse(status: StatusCode, msg: impl Into<String>) -> Response<Body> {
    let msg = msg.into();
    let body = json!({"message": msg, "errors": [{"message": msg}], "documentation_url": DOCS});
    let mut r = Response::new(full(body.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/json; charset=utf-8".parse().unwrap(),
    );
    r
}

fn not_found() -> Response<Body> {
    refuse(
        StatusCode::NOT_FOUND,
        "Not Found (gitgate: not found, or not open to this caller; ask the operator to add it to the caller's repos)",
    )
}

/// A refusal decided by policy, before anything went upstream.
struct No(StatusCode, String);

fn no(msg: impl Into<String>) -> No {
    No(StatusCode::FORBIDDEN, format!("gitgate: {}", msg.into()))
}

// ---- The plan for one request -------------------------------------------------------------------------------------------

/// Which token a forwarded request carries.
#[derive(Debug, Clone, PartialEq)]
enum Token {
    /// None at all (public endpoints such as `/meta`).
    Anonymous,
    /// A token for the whole installation with this permission set (`None`: the managed set).
    Installation(Option<Value>),
    /// A token pinned to `owner/repo` with this permission set (`None`: the managed set).
    Repo(String, String, Option<Value>),
}

struct Plan {
    token: Token,
    /// The body to send (possibly rewritten, e.g. a pull request forced to draft).
    body: Bytes,
    /// For the log and the audit: the REST route or the GraphQL operations.
    what: String,
    /// `owner/repo` when the request is about one.
    repo: Option<String>,
    /// A write worth an audit record.
    write: bool,
}

struct Req<'a> {
    state: &'a State,
    cfg: &'a Config,
    caller: &'a Caller,
    mode: Mode,
}

impl Req<'_> {
    fn repos_allowed(&self) -> &[String] {
        if !self.caller.scope.repos.is_empty() {
            &self.caller.scope.repos
        } else if self.mode == Mode::Managed {
            &self.cfg.managed_repos
        } else {
            &self.cfg.unmanaged_repos
        }
    }

    /// Whether the caller may reach `owner/repo` (served owners and allowlists); report-only allowlists let it through.
    fn reach(&self, owner: &str, repo: &str) -> bool {
        let owners = &self.cfg.owners;
        if !owners.is_empty() && !owners.iter().any(|o| o.eq_ignore_ascii_case(owner)) {
            return false;
        }
        if !repo_allowed(self.repos_allowed(), owner, repo) {
            if self.cfg.policy.enforces(Rule::Repos) {
                return false;
            }
            self.state
                .metrics
                .inc("gitgate_policy_evaluated_total", &[("rule", "repos")]);
        }
        true
    }

    fn read_perms(&self) -> Value {
        self.cfg.api_read.clone()
    }

    fn write_perms(&self) -> Value {
        self.cfg.api_write.clone()
    }

    /// The owner whose installation backs repository-less calls.
    fn home_owner(&self) -> &str {
        self.cfg.owners.first().map(String::as_str).unwrap_or("")
    }

    async fn token(&self, t: &Token, renew: bool) -> anyhow::Result<Option<Minted>> {
        let managed = Purpose::Push(Mode::Managed);
        let (owner, repo, purpose) = match t {
            Token::Anonymous => return Ok(None),
            Token::Installation(p) => (
                self.home_owner(),
                None,
                p.clone().map(Purpose::Custom).unwrap_or(managed),
            ),
            Token::Repo(o, r, p) => (
                o.as_str(),
                Some(r.as_str()),
                p.clone().map(Purpose::Custom).unwrap_or(managed),
            ),
        };
        let want = Want {
            owner,
            repo,
            purpose,
        };
        Ok(Some(
            self.state
                .tokens
                .token(&self.state.api, &want, renew)
                .await?,
        ))
    }

    /// What a node id names: from the cache, else asked of the upstream with an installation-wide read token.
    async fn node(&self, id: &str) -> Result<Node, No> {
        if let Some((n, at)) = self.state.ghapi.nodes.lock().unwrap().get(id)
            && at.elapsed() < Duration::from_secs(600)
        {
            return Ok(n.clone());
        }
        let q = "query($id: ID!) { node(id: $id) { __typename \
                 ... on Repository { nameWithOwner } \
                 ... on PullRequest { repository { nameWithOwner } headRefName headRepository { nameWithOwner } } \
                 ... on Issue { repository { nameWithOwner } } } }";
        let token = self
            .token(
                &Token::Installation(Some(
                    json!({"metadata":"read","pull_requests":"read","issues":"read"}),
                )),
                false,
            )
            .await
            .map_err(|e| {
                No(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("gitgate: no token to look up {id}: {e:#}"),
                )
            })?
            .map(|m| m.value)
            .unwrap_or_default();
        let (status, v) = self
            .state
            .api
            .call_url(
                Method::POST,
                &self.cfg.api_graphql,
                &token,
                Some(json!({"query": q, "variables": {"id": id}})),
            )
            .await
            .map_err(|e| {
                No(
                    StatusCode::BAD_GATEWAY,
                    format!("gitgate: looking up {id}: {e:#}"),
                )
            })?;
        let n = &v["data"]["node"];
        if status != 200 || n.is_null() {
            return Err(No(
                StatusCode::NOT_FOUND,
                format!("gitgate: {id} was not found"),
            ));
        }
        let s = |p: &Value| p.as_str().map(String::from);
        let node = Node {
            typename: s(&n["__typename"]).unwrap_or_default(),
            repo: s(&n["nameWithOwner"]).or_else(|| s(&n["repository"]["nameWithOwner"])),
            head_ref: s(&n["headRefName"]),
            head_repo: s(&n["headRepository"]["nameWithOwner"]),
        };
        self.state
            .ghapi
            .nodes
            .lock()
            .unwrap()
            .insert(id.to_string(), (node.clone(), Instant::now()));
        Ok(node)
    }

    /// An unmanaged pull request's head must be a branch of the same repository that this caller may push.
    async fn head_ok(&self, owner: &str, repo: &str, branch: &str) -> Result<(), No> {
        let cfg = self.cfg;
        let who = self.caller.name.as_str();
        let mut policy = cfg.policy.clone();
        policy.read_only |= self.caller.scope.read_only;
        let branches = if self.caller.scope.branches.is_empty() {
            &cfg.policy.branches
        } else {
            &self.caller.scope.branches
        };
        let default = if policy.protect_default_branch {
            let t = self
                .token(
                    &Token::Repo(owner.into(), repo.into(), Some(self.read_perms())),
                    false,
                )
                .await
                .map_err(|e| No(StatusCode::SERVICE_UNAVAILABLE, format!("gitgate: {e:#}")))?
                .map(|m| m.value)
                .unwrap_or_default();
            match self.state.default_branch(owner, repo, &t).await {
                Ok(b) => b,
                Err(_) => {
                    return Err(No(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "gitgate: could not learn the default branch, so the pull request is refused; try again shortly".into(),
                    ));
                }
            }
        } else {
            None
        };
        let mut owner_of = None;
        if let Some(ledger) = &self.state.ledger {
            owner_of = ledger
                .owner(&format!("{owner}/{repo}").to_ascii_lowercase(), branch)
                .await
                .map_err(|e| {
                    No(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("gitgate: ownership ledger: {e:#}"),
                    )
                })?
                .map(|c| c.caller);
        }
        let owns = |b: &str| b == branch && owner_of.as_deref() == Some(who);
        let pusher = Pusher {
            caller: who,
            branches,
            owns: &owns,
        };
        let ones = "1".repeat(40);
        let cmd = Command {
            old: ones.clone(),
            new: ones,
            reference: format!("refs/heads/{branch}"),
        };
        let mut found = pkt::refusals(
            std::slice::from_ref(&cmd),
            default.as_deref(),
            &policy,
            &pusher,
        );
        if self.state.ledger.is_some() {
            match &owner_of {
                Some(o) if o == who => {}
                Some(o) => found.push(pkt::Refusal {
                    reference: cmd.reference.clone(),
                    why: format!("{branch} belongs to {o}"),
                    rule: Rule::Ownership,
                }),
                None if pusher.in_namespace(branch) => {}
                None => found.push(pkt::Refusal {
                    reference: cmd.reference.clone(),
                    why: format!("{branch} was not pushed through gitgate by {who}"),
                    rule: Rule::Ownership,
                }),
            }
        }
        for f in found {
            if policy.enforces(f.rule) {
                return Err(no(format!(
                    "a pull request's head must be a branch {who} may push in unmanaged mode: {}",
                    f.why.trim_start_matches("unmanaged: ")
                )));
            }
            self.state.metrics.inc(
                "gitgate_policy_evaluated_total",
                &[("rule", f.rule.as_str())],
            );
        }
        Ok(())
    }

    /// The pull request a node id names, if its head is a branch of its own repository this caller may push.
    async fn own_pr_node(&self, id: &str) -> Result<(String, String), No> {
        let n = self.node(id).await?;
        if n.typename != "PullRequest" {
            return Err(no(format!(
                "{id} is a {}, not a pull request of yours",
                n.typename
            )));
        }
        let repo = n.repo.clone().unwrap_or_default();
        let (o, r) = repo
            .split_once('/')
            .ok_or_else(|| no("a pull request without a repository"))?;
        if !self.reach(o, r) {
            return Err(No(
                StatusCode::NOT_FOUND,
                "gitgate: not found, or not open to this caller".into(),
            ));
        }
        if n.head_repo.as_deref() != Some(repo.as_str()) {
            return Err(no(
                "only pull requests from a branch of the same repository may be changed",
            ));
        }
        self.head_ok(o, r, n.head_ref.as_deref().unwrap_or(""))
            .await?;
        Ok((o.to_string(), r.to_string()))
    }

    // ---- GraphQL --------------------------------------------------------------------------------------------------------

    async fn graphql(&self, body: &Bytes) -> Result<Plan, No> {
        let mut doc: Value = serde_json::from_slice(body)
            .map_err(|_| No(StatusCode::BAD_REQUEST, "gitgate: not JSON".into()))?;
        let query = doc["query"].as_str().unwrap_or("").to_string();
        let vars = doc
            .get("variables")
            .cloned()
            .filter(|v| v.is_object())
            .unwrap_or(json!({}));
        let ops = analyze(&query, &vars)
            .map_err(|e| No(StatusCode::BAD_REQUEST, format!("gitgate: {e}")))?;
        let what = ops
            .iter()
            .map(|o| {
                let k = match o.kind {
                    OpKind::Query => "query",
                    OpKind::Mutation => "mutation",
                    OpKind::Subscription => "subscription",
                };
                format!("{k} {}", o.name.as_deref().unwrap_or("-"))
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut repos: BTreeSet<(String, String)> = BTreeSet::new();
        let mut write = false;
        let mut vars_out = vars.clone();
        let named = |f: &TopField| -> Option<(String, String)> {
            let o = f.args.get("owner")?.value().as_str()?.to_string();
            let n = f.args.get("name")?.value().as_str()?.to_string();
            Some((o, n))
        };
        for op in &ops {
            if op.kind == OpKind::Subscription {
                return Err(no("subscriptions are not served"));
            }
            for f in &op.fields {
                if f.name == "repository" {
                    let (o, n) = named(f)
                        .ok_or_else(|| no("repository(owner:, name:) needs both, as strings"))?;
                    if !self.reach(&o, &n) {
                        return Err(No(
                            StatusCode::NOT_FOUND,
                            format!("gitgate: {o}/{n}: not found, or not open to this caller"),
                        ));
                    }
                    repos.insert((o.to_ascii_lowercase(), n.to_ascii_lowercase()));
                    continue;
                }
                if self.mode == Mode::Managed {
                    if op.kind == OpKind::Mutation {
                        write = true;
                    }
                    continue;
                }
                match (op.kind, f.name.as_str()) {
                    (
                        OpKind::Query,
                        "viewer" | "rateLimit" | "__typename" | "__schema" | "__type" | "search"
                        | "meta",
                    ) => {}
                    (OpKind::Query, "node") => {
                        let id = f
                            .args
                            .get("id")
                            .and_then(|a| a.value().as_str())
                            .ok_or_else(|| no("node(id:) needs an id"))?;
                        let n = self.node(id).await?;
                        let repo = n.repo.ok_or_else(|| {
                            no(format!("{id} ({}) belongs to no repository", n.typename))
                        })?;
                        let (o, r) = repo.split_once('/').unwrap_or((&repo, ""));
                        if !self.reach(o, r) {
                            return Err(No(
                                StatusCode::NOT_FOUND,
                                "gitgate: not found, or not open to this caller".into(),
                            ));
                        }
                        repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                    }
                    (OpKind::Query, other) => {
                        return Err(no(format!(
                            "unmanaged API reads may ask for repository, node, search, viewer, rateLimit and introspection; not {other}"
                        )));
                    }
                    (OpKind::Mutation, m) => {
                        write = true;
                        let (input_var, input) = match f.args.get("input") {
                            Some(Arg::Var(n, v)) => (n.clone(), v.clone()),
                            Some(Arg::Literal(v)) if m != "createPullRequest" => {
                                (String::new(), v.clone())
                            }
                            _ => {
                                return Err(no(format!(
                                    "{m}: pass its input as a variable ($input)"
                                )));
                            }
                        };
                        let id = |k: &str| input.get(k).and_then(Value::as_str).map(String::from);
                        match m {
                            "createPullRequest" => {
                                let rid = id("repositoryId")
                                    .ok_or_else(|| no("createPullRequest needs repositoryId"))?;
                                let n = self.node(&rid).await?;
                                if n.typename != "Repository" {
                                    return Err(no("repositoryId must name a repository"));
                                }
                                let repo = n.repo.unwrap_or_default();
                                let (o, r) = repo.split_once('/').unwrap_or((&repo, ""));
                                if !self.reach(o, r) {
                                    return Err(No(
                                        StatusCode::NOT_FOUND,
                                        "gitgate: not found, or not open to this caller".into(),
                                    ));
                                }
                                let head = id("headRefName")
                                    .ok_or_else(|| no("createPullRequest needs headRefName"))?;
                                let branch = match head.split_once(':') {
                                    Some((ho, b)) if ho.eq_ignore_ascii_case(o) => b.to_string(),
                                    Some(_) => {
                                        return Err(no(
                                            "a pull request from a fork is not served; push the branch to the repository itself",
                                        ));
                                    }
                                    None => head.clone(),
                                };
                                self.head_ok(o, r, &branch).await?;
                                vars_out[&input_var]["draft"] = Value::Bool(true);
                                repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                            }
                            "updatePullRequest" => {
                                for k in input
                                    .as_object()
                                    .map(|o| o.keys().cloned().collect::<Vec<_>>())
                                    .unwrap_or_default()
                                {
                                    if ![
                                        "pullRequestId",
                                        "title",
                                        "body",
                                        "labelIds",
                                        "assigneeIds",
                                        "milestoneId",
                                        "projectIds",
                                        "clientMutationId",
                                    ]
                                    .contains(&k.as_str())
                                    {
                                        return Err(no(format!(
                                            "updatePullRequest: {k} may not be changed in unmanaged mode"
                                        )));
                                    }
                                }
                                let pr = id("pullRequestId")
                                    .ok_or_else(|| no("updatePullRequest needs pullRequestId"))?;
                                let (o, r) = self.own_pr_node(&pr).await?;
                                repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                            }
                            "requestReviews" | "requestReviewsByLogin" => {
                                let pr = id("pullRequestId")
                                    .ok_or_else(|| no(format!("{m} needs pullRequestId")))?;
                                let (o, r) = self.own_pr_node(&pr).await?;
                                repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                            }
                            "addLabelsToLabelable"
                            | "addAssigneesToAssignable"
                            | "replaceActorsForAssignable" => {
                                let key = if m == "addLabelsToLabelable" {
                                    "labelableId"
                                } else {
                                    "assignableId"
                                };
                                let pr = id(key).ok_or_else(|| no(format!("{m} needs {key}")))?;
                                let (o, r) = self.own_pr_node(&pr).await?;
                                repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                            }
                            "addComment" => {
                                let s = id("subjectId")
                                    .ok_or_else(|| no("addComment needs subjectId"))?;
                                let n = self.node(&s).await?;
                                if n.typename != "PullRequest" && n.typename != "Issue" {
                                    return Err(no("comments go on pull requests and issues"));
                                }
                                let repo = n.repo.unwrap_or_default();
                                let (o, r) = repo.split_once('/').unwrap_or((&repo, ""));
                                if !self.reach(o, r) {
                                    return Err(No(
                                        StatusCode::NOT_FOUND,
                                        "gitgate: not found, or not open to this caller".into(),
                                    ));
                                }
                                repos.insert((o.to_ascii_lowercase(), r.to_ascii_lowercase()));
                            }
                            other => {
                                return Err(no(format!(
                                    "{other} is not allowed in unmanaged mode (allowed: createPullRequest as a draft, updatePullRequest, \
                                     addComment, requestReviews, addLabelsToLabelable, addAssigneesToAssignable); ask a person to do it"
                                )));
                            }
                        }
                    }
                    (OpKind::Subscription, _) => unreachable!(),
                }
            }
        }
        if repos.len() > 1 && self.mode == Mode::Unmanaged {
            return Err(no("one repository per request in unmanaged mode"));
        }
        let repo = repos.iter().next().cloned();
        let token = match (&repo, self.mode, write) {
            (Some((o, r)), Mode::Unmanaged, false) => {
                Token::Repo(o.clone(), r.clone(), Some(self.read_perms()))
            }
            (Some((o, r)), Mode::Unmanaged, true) => {
                Token::Repo(o.clone(), r.clone(), Some(self.write_perms()))
            }
            (None, Mode::Unmanaged, false) => Token::Installation(Some(meta_only())),
            (None, Mode::Unmanaged, true) => return Err(no("a write must name its repository")),
            (Some((o, r)), Mode::Managed, _) if repos.len() == 1 => {
                Token::Repo(o.clone(), r.clone(), None)
            }
            (_, Mode::Managed, _) => Token::Installation(None),
        };
        let body = if vars_out != vars {
            doc["variables"] = vars_out;
            Bytes::from(doc.to_string())
        } else {
            body.clone()
        };
        Ok(Plan {
            token,
            body,
            what,
            repo: repo.map(|(o, r)| format!("{o}/{r}")),
            write,
        })
    }

    // ---- REST -----------------------------------------------------------------------------------------------------------

    async fn rest(&self, method: &Method, path: &str, body: &Bytes) -> Result<Plan, No> {
        let segs: Vec<&str> = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let read = method == Method::GET || method == Method::HEAD;
        let plan = |token, body: Bytes, repo: Option<String>, write| Plan {
            token,
            body,
            what: format!("{method} /{}", segs.join("/")),
            repo,
            write,
        };
        if segs.iter().any(|s| *s == ".." || *s == ".") {
            return Err(No(StatusCode::BAD_REQUEST, "gitgate: not a path".into()));
        }
        match segs.as_slice() {
            [] | ["meta"] if read => return Ok(plan(Token::Anonymous, Bytes::new(), None, false)),
            ["rate_limit"] if read => {
                let t = if self.mode == Mode::Managed {
                    Token::Installation(None)
                } else {
                    Token::Installation(Some(meta_only()))
                };
                return Ok(plan(t, Bytes::new(), None, false));
            }
            _ => {}
        }
        let Some((&"repos", rest)) = segs.split_first() else {
            if self.mode == Mode::Managed {
                return Ok(plan(Token::Installation(None), body.clone(), None, !read));
            }
            return Err(no(format!(
                "unmanaged API calls reach /repos/<owner>/<repo>/... only; not {method} /{}",
                segs.join("/")
            )));
        };
        let [o, r, tail @ ..] = rest else {
            return Err(no("/repos/<owner>/<repo>/..."));
        };
        let (o, r) = (o.to_string(), r.to_string());
        if !self.reach(&o, &r) {
            return Err(No(StatusCode::NOT_FOUND, String::new()));
        }
        let repo = Some(format!("{o}/{r}"));
        if self.mode == Mode::Managed {
            return Ok(plan(Token::Repo(o, r, None), body.clone(), repo, !read));
        }
        if read {
            return Ok(plan(
                Token::Repo(o, r, Some(self.read_perms())),
                Bytes::new(),
                repo,
                false,
            ));
        }
        let write = |body: Bytes| {
            plan(
                Token::Repo(o.clone(), r.clone(), Some(self.write_perms())),
                body,
                repo.clone(),
                true,
            )
        };
        let json_body = || -> Result<Value, No> {
            serde_json::from_slice::<Value>(body)
                .ok()
                .filter(Value::is_object)
                .ok_or_else(|| {
                    No(
                        StatusCode::BAD_REQUEST,
                        "gitgate: the body is not a JSON object".into(),
                    )
                })
        };
        match (method.as_str(), tail) {
            ("POST", ["pulls"]) => {
                let mut v = json_body()?;
                let head = v["head"].as_str().unwrap_or("").to_string();
                let branch = match head.split_once(':') {
                    Some((ho, b)) if ho.eq_ignore_ascii_case(&o) => b.to_string(),
                    Some(_) => {
                        return Err(no(
                            "a pull request from a fork is not served; push the branch to the repository itself",
                        ));
                    }
                    None => head,
                };
                if branch.is_empty() {
                    return Err(no("a pull request needs head"));
                }
                self.head_ok(&o, &r, &branch).await?;
                v["draft"] = Value::Bool(true);
                Ok(write(Bytes::from(v.to_string())))
            }
            ("PATCH", ["pulls", n]) => {
                let v = json_body()?;
                if let Some(k) = v
                    .as_object()
                    .unwrap()
                    .keys()
                    .find(|k| !["title", "body"].contains(&k.as_str()))
                {
                    return Err(no(format!(
                        "only a pull request's title and body may be changed in unmanaged mode, not {k}"
                    )));
                }
                self.own_pr_rest(&o, &r, n).await?;
                Ok(write(body.clone()))
            }
            ("POST", ["pulls", n, "requested_reviewers"])
            | ("POST", ["issues", n, "labels" | "assignees"]) => {
                self.own_pr_rest(&o, &r, n).await?;
                Ok(write(body.clone()))
            }
            ("POST", ["issues", _, "comments"]) => Ok(write(body.clone())),
            _ => Err(no(format!(
                "{method} /repos/{o}/{r}/{} is not allowed in unmanaged mode (writes allowed: create a draft pull request, \
                 edit its title and body, comment, labels, assignees, reviewers); ask a person to do it",
                tail.join("/")
            ))),
        }
    }

    /// REST: pull request `n` of `o/r` must have its head in `o/r`, on a branch this caller may push.
    async fn own_pr_rest(&self, o: &str, r: &str, n: &str) -> Result<(), No> {
        let t = self
            .token(
                &Token::Repo(o.into(), r.into(), Some(self.read_perms())),
                false,
            )
            .await
            .map_err(|e| No(StatusCode::SERVICE_UNAVAILABLE, format!("gitgate: {e:#}")))?
            .map(|m| m.value)
            .unwrap_or_default();
        let (status, v) = self
            .state
            .api
            .call(Method::GET, &format!("/repos/{o}/{r}/pulls/{n}"), &t, None)
            .await
            .map_err(|e| No(StatusCode::BAD_GATEWAY, format!("gitgate: {e:#}")))?;
        if status == 404 {
            return Err(no(format!(
                "{o}/{r}#{n} is not a pull request (only pull requests of yours can be changed)"
            )));
        }
        if status != 200 {
            return Err(No(
                StatusCode::BAD_GATEWAY,
                format!("gitgate: looking up {o}/{r}#{n}: {status}"),
            ));
        }
        let head_repo = v["head"]["repo"]["full_name"].as_str().unwrap_or("");
        if !head_repo.eq_ignore_ascii_case(&format!("{o}/{r}")) {
            return Err(no(
                "only pull requests from a branch of the same repository may be changed",
            ));
        }
        self.head_ok(o, r, v["head"]["ref"].as_str().unwrap_or(""))
            .await
    }
}

// ---- Serving ------------------------------------------------------------------------------------------------------------

/// An audit record for an API write.
#[derive(Serialize)]
struct ApiRecord<'a> {
    time: String,
    kind: &'static str,
    request_id: &'a str,
    caller: &'a str,
    ip: String,
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<&'a str>,
    operation: &'a str,
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    ms: u64,
}

const PASS_UP: [&str; 6] = [
    "accept",
    "content-type",
    "if-none-match",
    "if-modified-since",
    "x-github-api-version",
    "graphql-features",
];
const PASS_DOWN: [&str; 14] = [
    "content-type",
    "content-length",
    "cache-control",
    "etag",
    "last-modified",
    "link",
    "x-github-request-id",
    "x-github-media-type",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "x-ratelimit-used",
    "x-ratelimit-resource",
    "retry-after",
];

/// The API mode of a request: managed for a caller that may use managed mode (unless it asks for unmanaged with
/// `X-Gitgate-Mode: unmanaged`), else unmanaged.
pub fn api_mode(caller: &Caller, headers: &HeaderMap) -> Mode {
    let down = headers
        .get("x-gitgate-mode")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("unmanaged"));
    if caller.managed && !down {
        Mode::Managed
    } else {
        Mode::Unmanaged
    }
}

pub async fn serve(
    state: Arc<State>,
    peer: SocketAddr,
    req: Request<Incoming>,
    rid: &str,
) -> Response<Body> {
    let cfg = &state.cfg;
    if !cfg.api_leg {
        return refuse(
            StatusCode::NOT_FOUND,
            "gitgate: the GitHub API leg is off (GITGATE_API_LEG)",
        );
    }
    let started = Instant::now();
    let ip: IpAddr = client_ip(peer.ip(), req.headers(), &cfg.trusted_proxies);
    let Some(caller) =
        crate::callers::identify(&cfg.callers, ip, presented(req.headers()).as_deref())
    else {
        state.metrics.inc(
            "gitgate_api_requests_total",
            &[
                ("mode", "-"),
                ("caller", "-"),
                ("decision", "unknown_caller"),
            ],
        );
        let mut r = refuse(
            StatusCode::UNAUTHORIZED,
            format!(
                "gitgate: this caller (seen as {ip}) is not known; set GH_ENTERPRISE_TOKEN to your gitgate secret"
            ),
        );
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"gitgate\"".parse().unwrap(),
        );
        return r;
    };
    let mode = api_mode(caller, req.headers());
    let m = mode.as_str();
    let who = caller.name.as_str();
    let per_minute = caller.scope.rate_per_minute.unwrap_or(cfg.rate_per_minute);
    if let Err(wait) = state.limiter.take(who, per_minute, cfg.rate_burst)
        && cfg.policy.enforces(Rule::Rate)
    {
        state
            .metrics
            .inc("gitgate_rate_limited_total", &[("caller", who)]);
        let mut r = refuse(
            StatusCode::TOO_MANY_REQUESTS,
            format!("gitgate: {who} is over its rate limit; try again in {wait} s"),
        );
        r.headers_mut()
            .insert(header::RETRY_AFTER, wait.to_string().parse().unwrap());
        return r;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .or_else(|| req.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(String::from);
    let (parts, body) = req.into_parts();
    let body = match http_body_util::Limited::new(body, MAX_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "gitgate: the request body is too large (1 MiB at most)",
            );
        }
    };
    let r = Req {
        state: &state,
        cfg,
        caller,
        mode,
    };
    let graphql = path == "/api/graphql";
    let decided = if graphql {
        if method != Method::POST {
            Err(No(
                StatusCode::METHOD_NOT_ALLOWED,
                "gitgate: GraphQL is POST".into(),
            ))
        } else {
            r.graphql(&body).await
        }
    } else {
        r.rest(&method, path.strip_prefix("/api/v3").unwrap_or(""), &body)
            .await
    };
    let plan = match decided {
        Ok(p) => p,
        Err(No(status, msg)) => {
            state.metrics.inc(
                "gitgate_api_requests_total",
                &[("mode", m), ("caller", who), ("decision", "refused")],
            );
            tracing::info!(request_id = rid, caller = who, mode = m, %method, path, status = status.as_u16(), "api refused: {msg}");
            if method != Method::GET && method != Method::HEAD {
                audit_api(
                    &state,
                    rid,
                    caller,
                    ip,
                    mode,
                    None,
                    &format!("{method} {path}"),
                    "refused",
                    Some(&msg),
                    None,
                    started,
                );
            }
            return if status == StatusCode::NOT_FOUND && msg.is_empty() {
                not_found()
            } else {
                refuse(status, msg)
            };
        }
    };
    let url = if graphql {
        cfg.api_graphql.clone()
    } else {
        let rest = path.strip_prefix("/api/v3").unwrap_or("");
        format!(
            "{}{}{}",
            cfg.api,
            rest,
            query.map(|q| format!("?{q}")).unwrap_or_default()
        )
    };
    let mut retries = 0;
    let mut renew = false;
    let res = loop {
        let token = match r.token(&plan.token, renew).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(request_id = rid, caller = who, "api token: {e:#}");
                let status = if e.is::<crate::upstream::Unreachable>() {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return refuse(
                    status,
                    "gitgate: no upstream token for this request right now; check the repository name, or try again",
                );
            }
        };
        let mut up = Request::builder().method(method.clone()).uri(&url);
        for h in PASS_UP {
            for v in parts.headers.get_all(h) {
                up = up.header(h, v);
            }
        }
        up = up.header(header::USER_AGENT, &cfg.user_agent);
        if let Some(t) = &token {
            up = up.header(header::AUTHORIZATION, format!("Bearer {}", t.value));
        }
        if !plan.body.is_empty() {
            up = up.header(header::CONTENT_LENGTH, plan.body.len());
        }
        let Ok(up) = up.body(full(plan.body.clone())) else {
            return refuse(
                StatusCode::BAD_REQUEST,
                "gitgate: a request gitgate cannot forward",
            );
        };
        let res = match tokio::time::timeout(cfg.upstream_timeout, state.client.request(up)).await {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                tracing::warn!(request_id = rid, "api upstream: {e:#}");
                return refuse(
                    StatusCode::BAD_GATEWAY,
                    "gitgate: the upstream did not answer; try again",
                );
            }
            Err(_) => {
                state.metrics.inc("gitgate_upstream_errors_total", &[]);
                return refuse(
                    StatusCode::GATEWAY_TIMEOUT,
                    "gitgate: the upstream timed out; try again",
                );
            }
        };
        // A just-minted token can be refused for a few seconds (see the git path). A 401 was not acted on, so it is
        // asked again whatever the method; a 404 only for reads.
        let st = res.status();
        let lag = st == StatusCode::UNAUTHORIZED
            || (st == StatusCode::NOT_FOUND && (method == Method::GET || method == Method::HEAD));
        if lag && token.as_ref().is_some_and(Minted::fresh) && retries < 4 {
            state.metrics.inc("gitgate_token_retries_total", &[]);
            tokio::time::sleep(Duration::from_millis(500 << retries)).await;
            retries += 1;
            renew = retries == 2;
            continue;
        }
        break res;
    };
    let status = res.status();
    state.metrics.inc(
        "gitgate_api_requests_total",
        &[("mode", m), ("caller", who), ("decision", "forwarded")],
    );
    tracing::info!(request_id = rid, caller = who, mode = m, %method, path, what = %plan.what, repo = plan.repo.as_deref().unwrap_or(""), status = status.as_u16(), ms = started.elapsed().as_millis() as u64, "api");
    if plan.write {
        audit_api(
            &state,
            rid,
            caller,
            ip,
            mode,
            plan.repo.as_deref(),
            &plan.what,
            "forwarded",
            None,
            Some(status.as_u16()),
            started,
        );
    }
    let (rp, rb) = res.into_parts();
    let mut out = Response::new(rb.boxed_unsync());
    *out.status_mut() = rp.status;
    let ours = format!("https://{host}/api/v3");
    for h in PASS_DOWN {
        for v in rp.headers.get_all(h) {
            // Pagination links point at the upstream API; point them back through gitgate.
            if h == "link"
                && let Ok(s) = v.to_str()
                && let Ok(nv) = s.replace(&cfg.api, &ours).parse()
            {
                out.headers_mut().append(h, nv);
                continue;
            }
            out.headers_mut().append(h, v.clone());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn audit_api(
    state: &State,
    rid: &str,
    caller: &Caller,
    ip: IpAddr,
    mode: Mode,
    repo: Option<&str>,
    operation: &str,
    decision: &'static str,
    reason: Option<&str>,
    status: Option<u16>,
    started: Instant,
) {
    state.audit.write(&ApiRecord {
        time: audit::rfc3339(SystemTime::now()),
        kind: "api",
        request_id: rid,
        caller: &caller.name,
        ip: ip.to_string(),
        mode: mode.as_str(),
        repo,
        operation,
        decision,
        reason,
        status,
        ms: started.elapsed().as_millis() as u64,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_operations_fragments_and_variables() {
        let q = r#"
            query PullRequestStatus($owner: String!, $repo: String!) {
                repository(owner: $owner, name: $repo) { ...Repo }
                ...Top
            }
            fragment Top on Query { viewer { login } rl: rateLimit { remaining } }
            fragment Repo on Repository { defaultBranchRef { name } }
            mutation PullRequestCreate($input: CreatePullRequestInput!) {
                createPullRequest(input: $input) { pullRequest { url } }
            }
        "#;
        let vars = json!({"owner": "acme", "repo": "web", "input": {"draft": false}});
        let ops = analyze(q, &vars).unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].kind, OpKind::Query);
        assert_eq!(ops[0].name.as_deref(), Some("PullRequestStatus"));
        let names: Vec<_> = ops[0].fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["repository", "viewer", "rateLimit"]);
        assert_eq!(
            ops[0].fields[0].args["owner"],
            Arg::Var("owner".into(), json!("acme"))
        );
        assert_eq!(ops[1].kind, OpKind::Mutation);
        assert_eq!(
            ops[1].fields[0].args["input"],
            Arg::Var("input".into(), json!({"draft": false}))
        );
        let lit = analyze(
            r#"{ repository(owner: "acme", name: "web") { id } }"#,
            &json!({}),
        )
        .unwrap();
        assert_eq!(lit[0].fields[0].args["name"], Arg::Literal(json!("web")));
        // gh's feature detection on GHES: aliased introspection.
        let fd = analyze(
            r#"query { Issue: __type(name: "Issue") { fields { name } } }"#,
            &json!({}),
        )
        .unwrap();
        assert_eq!(fd[0].fields[0].name, "__type");
    }

    #[test]
    fn refuses_what_is_not_graphql() {
        assert!(analyze("not graphql {", &json!({})).is_err());
        assert!(analyze("fragment F on Query { viewer { login } }", &json!({})).is_err());
        assert!(analyze("{ ...Missing }", &json!({})).is_err());
        let deep = "query { ...A } fragment A on Query { ...A }";
        assert!(
            analyze(deep, &json!({})).is_err(),
            "a fragment cycle is cut off"
        );
    }

    #[test]
    fn api_paths_and_modes() {
        assert!(is_api("/api/graphql") && is_api("/api/v3/repos/a/b") && is_api("/api/v3"));
        assert!(!is_api("/api/v3x") && !is_api("/acme/api/v3") && !is_api("/api"));
        let mut c = crate::callers::from_mode_settings(vec![], Some("m"), vec![], None).remove(0);
        let mut h = HeaderMap::new();
        assert_eq!(api_mode(&c, &h), Mode::Managed);
        h.insert("x-gitgate-mode", "unmanaged".parse().unwrap());
        assert_eq!(api_mode(&c, &h), Mode::Unmanaged);
        c.managed = false;
        assert_eq!(api_mode(&c, &HeaderMap::new()), Mode::Unmanaged);
    }
}
