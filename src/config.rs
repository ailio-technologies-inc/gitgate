//! Every setting comes from the environment (a `.env` file is read first when present). See `.env.example`.

use crate::{
    audit::Sinks,
    callers::Caller,
    pkt::{Deletes, Policy, Rule},
};
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf, time::Duration};

/// How much a request may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Full git access: every fetch and push the upstream credential allows.
    Managed,
    /// Fetches, and pushes of ordinary branches only (see [`Policy`]).
    Unmanaged,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Managed => "managed",
            Mode::Unmanaged => "unmanaged",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "managed" => Some(Mode::Managed),
            "unmanaged" => Some(Mode::Unmanaged),
            _ => None,
        }
    }
}

/// The credential gitgate adds upstream.
#[derive(Clone)]
pub enum Credential {
    /// A fixed token (a fine-grained or classic personal access token), from the environment or a file re-read every minute.
    Token {
        value: Option<String>,
        file: Option<PathBuf>,
    },
    /// A GitHub App: installation tokens are minted and renewed in memory, one per repository and purpose (see [`AppScope`]).
    App {
        id: String,
        key_pem: String,
        installation_id: Option<u64>,
        /// The permissions asked for a fetch's token.
        fetch: Value,
        /// The permissions asked for an unmanaged push's token: never `workflows` (see [`check_unmanaged`]).
        unmanaged: Value,
        /// The permissions asked for a managed push's token; None asks for everything the installation has.
        managed: Option<Value>,
        scope: AppScope,
    },
}

/// What an App token is minted for: one repository (GitHub then refuses the token anywhere else), or the whole installation
/// (fewer mints, for organizations that hit GitHub's rate limit on them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScope {
    Repository,
    Installation,
}

/// A fetch reads the repository; `metadata` is what every token needs.
pub fn default_fetch() -> Value {
    json!({ "contents": "read", "metadata": "read" })
}

/// An unmanaged push writes branches, and nothing under `.github/workflows/` (GitHub wants `workflows` for that).
pub fn default_unmanaged() -> Value {
    json!({ "contents": "write", "metadata": "read" })
}

/// Refuses a permission set that is not a non-empty JSON object (GitHub reads an empty one as "everything").
fn check_permissions(name: &str, v: &Value) -> Result<()> {
    match v.as_object() {
        Some(m) if !m.is_empty() => Ok(()),
        _ => bail!("{name}: expected a JSON object of permissions, e.g. {{\"contents\":\"read\"}}"),
    }
}

/// Whether `v` names `workflows` anywhere: as a key, or as a value, at any depth.
fn names_workflows(v: &Value) -> bool {
    match v {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| k == "workflows" || names_workflows(v)),
        Value::Array(a) => a.iter().any(names_workflows),
        Value::String(s) => s == "workflows",
        _ => false,
    }
}

/// An unmanaged push's token must never carry `workflows`: without it GitHub itself refuses a push that touches
/// `.github/workflows/`, whatever gitgate's own checks let through.
pub fn check_unmanaged(v: &Value) -> Result<()> {
    check_permissions("GITGATE_APP_PERMISSIONS_UNMANAGED", v)?;
    if names_workflows(v) {
        bail!(
            "GITGATE_APP_PERMISSIONS_UNMANAGED names workflows: an unmanaged push may never change .github/workflows/; remove it"
        );
    }
    Ok(())
}

impl Credential {
    /// A GitHub App with the documented defaults: per-repository tokens, read for fetches, write for unmanaged pushes,
    /// everything the installation has for managed pushes.
    pub fn app(id: impl Into<String>, key_pem: impl Into<String>) -> Credential {
        Credential::App {
            id: id.into(),
            key_pem: key_pem.into(),
            installation_id: None,
            fetch: default_fetch(),
            unmanaged: default_unmanaged(),
            managed: None,
            scope: AppScope::Repository,
        }
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credential::Token { file, .. } => f
                .debug_struct("Token")
                .field("file", file)
                .finish_non_exhaustive(),
            Credential::App {
                id,
                installation_id,
                scope,
                ..
            } => f
                .debug_struct("App")
                .field("id", id)
                .field("installation_id", installation_id)
                .field("scope", scope)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Where git is served: `https://github.com`, or a GitHub Enterprise host.
    pub upstream: String,
    /// The REST API: `https://api.github.com`, or `https://<host>/api/v3`.
    pub api: String,
    /// Owners (orgs or users) gitgate serves; empty serves any owner the credential reaches.
    pub owners: Vec<String>,
    pub credential: Credential,
    /// The mode of a URL that names none.
    pub default_mode: Mode,
    /// Who may call, and as whom: `GITGATE_CALLERS_FILE` and the mode-wide `*_FROM` / `*_SECRET` settings.
    pub callers: Vec<Caller>,
    /// Proxies whose `X-Forwarded-For` is believed for the caller's address.
    pub trusted_proxies: Vec<IpNet>,
    pub policy: Policy,
    /// `owner/repo` globs each mode may reach; empty reaches every repository of the served owners. A caller's own
    /// `repos` replace its mode's list.
    pub managed_repos: Vec<String>,
    pub unmanaged_repos: Vec<String>,
    /// Requests per minute per caller (a token bucket); 0 is no limit. A caller's `rate_per_minute` replaces it.
    pub rate_per_minute: u32,
    /// How many requests a caller may make at once before the rate applies; 0 means the per-minute rate.
    pub rate_burst: u32,
    /// Where gitgate keeps state (the branch ownership ledger); none keeps none.
    pub state_dir: Option<PathBuf>,
    /// Unmanaged pushes may update only branches their caller created through gitgate (needs `state_dir`).
    pub branch_ownership: bool,
    /// Approve-then-repush holds (needs `state_dir`), and the rules whose refusals become holds.
    pub holds: bool,
    pub hold_rules: Vec<Rule>,
    /// Serve the GitHub API leg (`/api/v3/...`, `/api/graphql`).
    pub api_leg: bool,
    /// The upstream GraphQL endpoint: `https://api.github.com/graphql`, or `https://<host>/api/graphql`.
    pub api_graphql: String,
    /// The permissions of an unmanaged caller's API reads and writes (App tokens, pinned to the repository).
    pub api_read: serde_json::Value,
    pub api_write: serde_json::Value,
    /// Built-in TLS: a PEM certificate chain and its key.
    pub tls: Option<(PathBuf, PathBuf)>,
    /// The user agent sent upstream when the caller's is not git's own.
    pub user_agent: String,
    pub max_command_bytes: usize,
    pub upstream_timeout: Duration,
    pub log_json: bool,
    /// Where push audit records go besides the log.
    pub audit: Sinks,
    /// The Git LFS batch API proxy.
    pub lfs: Lfs,
    /// The pack content policy for unmanaged pushes (`GITGATE_CONTENT_POLICY`); None streams pushes unread.
    pub content: Option<crate::content::ContentPolicy>,
    /// The fetch cache's directory (a bare mirror per repository); none: no cache.
    pub cache_dir: Option<PathBuf>,
    /// The most the fetch cache may hold before the least recently used mirrors are removed; none: no limit.
    pub cache_max_bytes: Option<u64>,
}

/// Git LFS: what an unmanaged caller may upload, and whether object transfers go through gitgate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lfs {
    /// Unmanaged callers may upload LFS objects (`GITGATE_UNMANAGED_LFS_UPLOAD`).
    pub unmanaged_upload: bool,
    /// The largest object an unmanaged caller may upload (`GITGATE_LFS_MAX_OBJECT_BYTES`); None is no limit.
    pub max_object_bytes: Option<u64>,
    /// Rewrite the batch response's transfer URLs to gitgate and stream the transfers through it
    /// (`GITGATE_LFS_PROXY_TRANSFERS`).
    pub proxy_transfers: bool,
    /// Where clients reach gitgate, for those URLs (`GITGATE_LFS_TRANSFER_BASE_URL`); None derives it from the request.
    pub transfer_base_url: Option<String>,
}

impl Default for Lfs {
    fn default() -> Lfs {
        Lfs {
            unmanaged_upload: true,
            max_object_bytes: None,
            proxy_transfers: false,
            transfer_base_url: None,
        }
    }
}

impl Default for Config {
    /// Defaults as documented, with no credential and no callers (for tests and embedding).
    fn default() -> Config {
        Config {
            listen: "127.0.0.1:8080".parse().unwrap(),
            upstream: "https://github.com".into(),
            api: "https://api.github.com".into(),
            owners: vec![],
            credential: Credential::Token {
                value: None,
                file: None,
            },
            default_mode: Mode::Unmanaged,
            callers: vec![],
            trusted_proxies: vec![],
            policy: Policy::default(),
            managed_repos: vec![],
            unmanaged_repos: vec![],
            rate_per_minute: 0,
            rate_burst: 0,
            state_dir: None,
            branch_ownership: false,
            holds: false,
            hold_rules: vec![Rule::Protected],
            api_leg: false,
            api_graphql: "https://api.github.com/graphql".into(),
            api_read: crate::ghapi::default_read(),
            api_write: crate::ghapi::default_write(),
            tls: None,
            user_agent: BROWSER_UA.into(),
            max_command_bytes: 1024 * 1024,
            upstream_timeout: Duration::from_secs(600),
            log_json: false,
            audit: Sinks::default(),
            lfs: Lfs::default(),
            content: None,
            cache_dir: None,
            cache_max_bytes: None,
        }
    }
}

/// The `.env` file's settings, read at start and again on `SIGHUP`. They never override the process environment.
static DOTENV: std::sync::RwLock<Option<std::collections::HashMap<String, String>>> =
    std::sync::RwLock::new(None);

/// Reads `.env` from the working directory, if there is one (again on every call, for a reload).
pub fn load_dotenv() -> Result<()> {
    let map = match dotenvy::from_path_iter(".env") {
        Ok(iter) => iter
            .collect::<Result<std::collections::HashMap<_, _>, _>>()
            .context(".env")?,
        Err(e) if e.not_found() => Default::default(),
        Err(e) => return Err(e).context(".env"),
    };
    *DOTENV.write().unwrap() = Some(map);
    Ok(())
}

/// A setting: the environment's value, else `.env`'s; empty counts as unset.
pub fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .or_else(|| DOTENV.read().unwrap().as_ref()?.get(name).cloned())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn var(name: &str) -> Option<String> {
    setting(name)
}

/// A value from `NAME`, or from the file named by `NAME_FILE` (for Kubernetes and Docker secrets).
fn secret(name: &str) -> Result<Option<String>> {
    if let Some(v) = var(name) {
        return Ok(Some(v));
    }
    match var(&format!("{name}_FILE")) {
        Some(path) => Ok(Some(
            std::fs::read_to_string(&path)
                .with_context(|| format!("{name}_FILE={path}"))?
                .trim()
                .to_string(),
        )),
        None => Ok(None),
    }
}

/// A JSON value from `NAME`, if set.
fn json_var(name: &str) -> Result<Option<Value>> {
    var(name)
        .map(|v| serde_json::from_str(&v).with_context(|| format!("{name}: not JSON")))
        .transpose()
}

pub(crate) fn list(name: &str) -> Vec<String> {
    var(name)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn nets(name: &str) -> Result<Vec<IpNet>> {
    list(name)
        .into_iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<std::net::IpAddr>().map(IpNet::from))
                .with_context(|| format!("{name}: {s} is not an address or a network"))
        })
        .collect()
}

pub(crate) fn flag(name: &str, default: bool) -> Result<bool> {
    match var(name).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(v) => bail!("{name}={v}: expected true or false"),
    }
}

pub(crate) fn num<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    match var(name) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|_| anyhow::anyhow!("{name}={v}: not a number")),
    }
}

/// GitHub's GraphQL endpoint for a REST base: `https://api.github.com/graphql`, or `https://<ghes>/api/graphql`.
pub fn graphql_of(api: &str) -> String {
    match api.strip_suffix("/api/v3") {
        Some(host) => format!("{host}/api/graphql"),
        None => format!("{api}/graphql"),
    }
}

/// An API permission set: a JSON object that never names `workflows` and never writes contents.
fn api_perms(name: &str, default: serde_json::Value) -> Result<serde_json::Value> {
    let Some(v) = var(name) else {
        return Ok(default);
    };
    let p: serde_json::Value =
        serde_json::from_str(&v).with_context(|| format!("{name}: not JSON"))?;
    let Some(o) = p.as_object().filter(|o| !o.is_empty()) else {
        bail!("{name}: a non-empty JSON object of permissions");
    };
    if o.contains_key("workflows") || o.get("contents").and_then(|c| c.as_str()) == Some("write") {
        bail!("{name}: the API leg's unmanaged tokens never hold workflows or contents write");
    }
    Ok(p)
}

/// `owner/repo` globs, lowercased (GitHub's names are case-insensitive).
fn repo_globs(name: &str) -> Result<Vec<String>> {
    list(name)
        .into_iter()
        .map(|g| {
            if !g.contains('/') {
                bail!("{name}: {g}: an owner/repo pattern, e.g. acme/web or acme/api-*");
            }
            Ok(g.to_ascii_lowercase())
        })
        .collect()
}

/// The callers file's callers, then the callers the mode-wide settings stand for.
fn load_callers() -> Result<Vec<Caller>> {
    let mut callers = match var("GITGATE_CALLERS_FILE") {
        Some(path) => crate::callers::load(std::path::Path::new(&path))?,
        None => vec![],
    };
    callers.extend(crate::callers::from_mode_settings(
        nets("GITGATE_MANAGED_FROM")?,
        secret("GITGATE_MANAGED_SECRET")?.as_deref(),
        nets("GITGATE_UNMANAGED_FROM")?,
        secret("GITGATE_UNMANAGED_SECRET")?.as_deref(),
    ));
    Ok(callers)
}

const BROWSER_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

impl Config {
    /// Reads the configuration from the environment.
    pub fn from_env() -> Result<Config> {
        let credential = if let Some(id) = var("GITGATE_APP_ID") {
            let key_pem = secret("GITGATE_APP_PRIVATE_KEY")?
                .context("GITGATE_APP_ID is set but GITGATE_APP_PRIVATE_KEY(_FILE) is not")?;
            let installation_id = match var("GITGATE_APP_INSTALLATION_ID") {
                Some(v) => Some(
                    v.parse()
                        .context("GITGATE_APP_INSTALLATION_ID: not a number")?,
                ),
                None => None,
            };
            let fetch = json_var("GITGATE_APP_PERMISSIONS_FETCH")?.unwrap_or_else(default_fetch);
            check_permissions("GITGATE_APP_PERMISSIONS_FETCH", &fetch)?;
            let unmanaged =
                json_var("GITGATE_APP_PERMISSIONS_UNMANAGED")?.unwrap_or_else(default_unmanaged);
            check_unmanaged(&unmanaged)?;
            // Managed: its own setting, else the older one-for-all setting, else everything the installation has.
            let managed = match json_var("GITGATE_APP_PERMISSIONS_MANAGED")? {
                Some(v) => Some(v),
                None => json_var("GITGATE_APP_PERMISSIONS")?,
            };
            if let Some(m) = &managed {
                check_permissions("GITGATE_APP_PERMISSIONS_MANAGED", m)?;
            }
            let scope = match var("GITGATE_APP_TOKEN_SCOPE").as_deref() {
                None | Some("repository") => AppScope::Repository,
                Some("installation") => AppScope::Installation,
                Some(v) => bail!("GITGATE_APP_TOKEN_SCOPE={v}: repository or installation"),
            };
            Credential::App {
                id,
                key_pem: key_pem.replace("\\n", "\n"),
                installation_id,
                fetch,
                unmanaged,
                managed,
                scope,
            }
        } else {
            let value = var("GITGATE_TOKEN");
            let file = var("GITGATE_TOKEN_FILE").map(PathBuf::from);
            if value.is_none() && file.is_none() {
                bail!(
                    "no upstream credential: set GITGATE_TOKEN, GITGATE_TOKEN_FILE, or GITGATE_APP_ID with GITGATE_APP_PRIVATE_KEY"
                );
            }
            Credential::Token { value, file }
        };
        let default_mode = match var("GITGATE_DEFAULT_MODE") {
            None => Mode::Unmanaged,
            Some(m) => Mode::parse(&m)
                .with_context(|| format!("GITGATE_DEFAULT_MODE={m}: managed or unmanaged"))?,
        };
        let mut policy = Policy::default();
        if var("GITGATE_PROTECTED_BRANCHES").is_some() {
            policy.protected = list("GITGATE_PROTECTED_BRANCHES");
        }
        policy.protect_default_branch = flag("GITGATE_PROTECT_DEFAULT_BRANCH", true)?;
        policy.allow_tags = flag("GITGATE_UNMANAGED_ALLOW_TAGS", false)?;
        policy.deletes = match var("GITGATE_UNMANAGED_ALLOW_DELETES").as_deref() {
            None | Some("0" | "false" | "no" | "off") => Deletes::No,
            Some("1" | "true" | "yes" | "on") => Deletes::Yes,
            Some("own") => Deletes::Own,
            Some(v) => bail!("GITGATE_UNMANAGED_ALLOW_DELETES={v}: false, true or own"),
        };
        policy.branches = list("GITGATE_UNMANAGED_BRANCHES");
        policy.read_only = flag("GITGATE_UNMANAGED_READ_ONLY", false)?;
        for r in list("GITGATE_POLICY_EVALUATE") {
            policy.evaluate.push(Rule::parse_evaluable(&r).with_context(|| {
                format!("GITGATE_POLICY_EVALUATE: {r}: one of branches, deletes, ownership, repos, read_only, rate, content")
            })?);
        }
        let state_dir = var("GITGATE_STATE_DIR").map(PathBuf::from);
        let content = crate::content::ContentPolicy::from_env(state_dir.as_deref())?;
        let branch_ownership = flag("GITGATE_UNMANAGED_BRANCH_OWNERSHIP", false)?;
        let holds = flag("GITGATE_HOLDS", false)?;
        if holds && state_dir.is_none() {
            bail!("GITGATE_HOLDS needs GITGATE_STATE_DIR (where the holds are kept)");
        }
        let hold_rules = match var("GITGATE_HOLD_RULES") {
            None => vec![Rule::Protected],
            Some(_) => list("GITGATE_HOLD_RULES")
                .iter()
                .map(|r| {
                    Rule::parse(r).with_context(|| {
                        format!("GITGATE_HOLD_RULES: {r}: e.g. protected, tags, branches, deletes")
                    })
                })
                .collect::<Result<_>>()?,
        };
        if branch_ownership && state_dir.is_none() {
            bail!(
                "GITGATE_UNMANAGED_BRANCH_OWNERSHIP needs GITGATE_STATE_DIR (where the ownership ledger is kept)"
            );
        }
        let upstream = var("GITGATE_UPSTREAM")
            .unwrap_or_else(|| "https://github.com".into())
            .trim_end_matches('/')
            .to_string();
        let api = var("GITGATE_API")
            .unwrap_or_else(|| "https://api.github.com".into())
            .trim_end_matches('/')
            .to_string();
        let api_graphql = var("GITGATE_API_GRAPHQL").unwrap_or_else(|| graphql_of(&api));
        Ok(Config {
            listen: var("GITGATE_LISTEN")
                .unwrap_or_else(|| "127.0.0.1:8080".into())
                .parse()
                .context("GITGATE_LISTEN: not host:port")?,
            upstream,
            api,
            owners: list("GITGATE_OWNERS"),
            credential,
            default_mode,
            callers: load_callers()?,
            trusted_proxies: nets("GITGATE_TRUSTED_PROXIES")?,
            policy,
            managed_repos: repo_globs("GITGATE_MANAGED_REPOS")?,
            unmanaged_repos: repo_globs("GITGATE_UNMANAGED_REPOS")?,
            rate_per_minute: num("GITGATE_RATE_LIMIT", 0)?,
            rate_burst: num("GITGATE_RATE_BURST", 0)?,
            state_dir,
            branch_ownership,
            holds,
            hold_rules,
            api_leg: flag("GITGATE_API_LEG", false)?,
            api_graphql,
            api_read: api_perms(
                "GITGATE_APP_PERMISSIONS_API_READ",
                crate::ghapi::default_read(),
            )?,
            api_write: api_perms(
                "GITGATE_APP_PERMISSIONS_API_WRITE",
                crate::ghapi::default_write(),
            )?,
            tls: match (var("GITGATE_TLS_CERT_FILE"), var("GITGATE_TLS_KEY_FILE")) {
                (Some(c), Some(k)) => Some((c.into(), k.into())),
                (None, None) => None,
                _ => bail!("GITGATE_TLS_CERT_FILE and GITGATE_TLS_KEY_FILE go together"),
            },
            user_agent: var("GITGATE_USER_AGENT").unwrap_or_else(|| BROWSER_UA.into()),
            max_command_bytes: num("GITGATE_MAX_COMMAND_BYTES", 1024 * 1024)?,
            upstream_timeout: Duration::from_secs(num("GITGATE_UPSTREAM_TIMEOUT_SECS", 600)?),
            log_json: var("GITGATE_LOG_FORMAT").as_deref() == Some("json"),
            audit: Sinks {
                file: var("GITGATE_AUDIT_FILE").map(PathBuf::from),
                webhook: var("GITGATE_AUDIT_WEBHOOK"),
                webhook_secret: secret("GITGATE_AUDIT_WEBHOOK_SECRET")?,
            },
            lfs: Lfs {
                unmanaged_upload: flag("GITGATE_UNMANAGED_LFS_UPLOAD", true)?,
                max_object_bytes: match num("GITGATE_LFS_MAX_OBJECT_BYTES", 0u64)? {
                    0 => None,
                    n => Some(n),
                },
                proxy_transfers: flag("GITGATE_LFS_PROXY_TRANSFERS", false)?,
                transfer_base_url: match var("GITGATE_LFS_TRANSFER_BASE_URL") {
                    Some(u) if u.starts_with("http://") || u.starts_with("https://") => {
                        Some(u.trim_end_matches('/').to_string())
                    }
                    Some(u) => {
                        bail!("GITGATE_LFS_TRANSFER_BASE_URL={u}: an http:// or https:// URL")
                    }
                    None => None,
                },
            },
            content,
            cache_dir: var("GITGATE_CACHE_DIR").map(PathBuf::from),
            cache_max_bytes: match var("GITGATE_CACHE_MAX_BYTES") {
                Some(_) => Some(num("GITGATE_CACHE_MAX_BYTES", 0)?),
                None => None,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unmanaged_permission_set_never_names_workflows() {
        assert!(check_unmanaged(&default_unmanaged()).is_ok());
        assert!(check_unmanaged(&json!({ "contents": "write", "pull_requests": "write" })).is_ok());
        for bad in [
            json!({ "contents": "write", "workflows": "write" }),
            json!({ "contents": "write", "workflows": "read" }),
            json!({ "contents": "write", "x": { "workflows": "write" } }),
            json!({ "contents": "write", "x": ["workflows"] }),
        ] {
            let e = check_unmanaged(&bad).unwrap_err().to_string();
            assert!(e.contains("names workflows"), "{bad}: {e}");
        }
        // Empty, or not an object: GitHub would read an empty set as everything the installation has.
        for bad in [json!({}), json!("contents"), json!(["contents"])] {
            assert!(check_unmanaged(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_app_defaults_are_narrow() {
        let Credential::App {
            fetch,
            unmanaged,
            managed,
            scope,
            ..
        } = Credential::app("1", "key")
        else {
            unreachable!()
        };
        assert_eq!(fetch, json!({ "contents": "read", "metadata": "read" }));
        assert_eq!(
            unmanaged,
            json!({ "contents": "write", "metadata": "read" })
        );
        assert_eq!(managed, None);
        assert_eq!(scope, AppScope::Repository);
    }
}
