//! Every setting comes from the environment (a `.env` file is read first when present). See `.env.example`.

use crate::{
    audit::Sinks,
    callers::Caller,
    pkt::{Deletes, Policy, Rule},
};
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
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
    /// A GitHub App: installation tokens are minted and renewed in memory.
    App {
        id: String,
        key_pem: String,
        installation_id: Option<u64>,
        permissions: Option<serde_json::Value>,
    },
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
                ..
            } => f
                .debug_struct("App")
                .field("id", id)
                .field("installation_id", installation_id)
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
    /// The user agent sent upstream when the caller's is not git's own.
    pub user_agent: String,
    pub max_command_bytes: usize,
    pub upstream_timeout: Duration,
    pub log_json: bool,
    /// Where push audit records go besides the log.
    pub audit: Sinks,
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
            user_agent: BROWSER_UA.into(),
            max_command_bytes: 1024 * 1024,
            upstream_timeout: Duration::from_secs(600),
            log_json: false,
            audit: Sinks::default(),
        }
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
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

fn list(name: &str) -> Vec<String> {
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

fn flag(name: &str, default: bool) -> Result<bool> {
    match var(name).as_deref() {
        None => Ok(default),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "no" | "off") => Ok(false),
        Some(v) => bail!("{name}={v}: expected true or false"),
    }
}

fn num<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    match var(name) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|_| anyhow::anyhow!("{name}={v}: not a number")),
    }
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
            let permissions = match var("GITGATE_APP_PERMISSIONS") {
                Some(v) => {
                    Some(serde_json::from_str(&v).context("GITGATE_APP_PERMISSIONS: not JSON")?)
                }
                None => None,
            };
            Credential::App {
                id,
                key_pem: key_pem.replace("\\n", "\n"),
                installation_id,
                permissions,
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
                format!("GITGATE_POLICY_EVALUATE: {r}: one of branches, deletes, ownership, repos, read_only, rate")
            })?);
        }
        let state_dir = var("GITGATE_STATE_DIR").map(PathBuf::from);
        let branch_ownership = flag("GITGATE_UNMANAGED_BRANCH_OWNERSHIP", false)?;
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
            user_agent: var("GITGATE_USER_AGENT").unwrap_or_else(|| BROWSER_UA.into()),
            max_command_bytes: num("GITGATE_MAX_COMMAND_BYTES", 1024 * 1024)?,
            upstream_timeout: Duration::from_secs(num("GITGATE_UPSTREAM_TIMEOUT_SECS", 600)?),
            log_json: var("GITGATE_LOG_FORMAT").as_deref() == Some("json"),
            audit: Sinks {
                file: var("GITGATE_AUDIT_FILE").map(PathBuf::from),
                webhook: var("GITGATE_AUDIT_WEBHOOK"),
                webhook_secret: secret("GITGATE_AUDIT_WEBHOOK_SECRET")?,
            },
        })
    }
}
