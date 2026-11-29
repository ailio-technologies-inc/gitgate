//! Named callers: one identity per agent or machine, so a push is attributed, a leaked secret is revoked alone, and policy
//! can differ per caller.
//!
//! Callers come from `GITGATE_CALLERS_FILE` (TOML, one `[[caller]]` table each), plus the mode-wide settings
//! (`GITGATE_MANAGED_FROM`/`_SECRET`, `GITGATE_UNMANAGED_FROM`/`_SECRET`), which become callers named `managed` and
//! `unmanaged`. The file stores a SHA-256 of each secret, never the secret, so the file is not itself a credential.

use crate::config::Mode;
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;
use std::{net::IpAddr, path::Path};

/// One caller: who it is, how it is recognised, and what it may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Shown in logs, metrics and the audit log; `{caller}` in branch patterns expands to it.
    pub name: String,
    /// Lowercase hex SHA-256 of the secret the caller presents (Basic password or Bearer token).
    pub secret_sha256: Option<String>,
    /// Networks the caller connects from. With a secret, the address must also match; without one, the address alone
    /// identifies the caller.
    pub from: Vec<IpNet>,
    /// Whether the caller may use managed mode. Every caller may use unmanaged (managed implies unmanaged).
    pub managed: bool,
    /// Per-caller scope; empty fields fall back to the mode's settings.
    pub scope: Scope,
}

/// What a caller is limited to beyond its mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// `owner/repo` globs this caller may reach; empty means the mode's list.
    pub repos: Vec<String>,
    /// Branch globs this caller may push in unmanaged mode; empty means the mode's list. `{caller}` expands to the name.
    pub branches: Vec<String>,
    /// Refuse every push from this caller.
    pub read_only: bool,
    /// Requests per minute, overriding `GITGATE_RATE_LIMIT`.
    pub rate_per_minute: Option<u32>,
}

impl Caller {
    pub fn may(&self, mode: Mode) -> bool {
        mode == Mode::Unmanaged || self.managed
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    caller: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    secret_sha256: Option<String>,
    #[serde(default)]
    from: Vec<String>,
    #[serde(default)]
    modes: Vec<String>,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    branches: Vec<String>,
    #[serde(default)]
    read_only: bool,
    rate_per_minute: Option<u32>,
    #[serde(default)]
    revoked: bool,
}

/// Names are labels in metrics and parts of branch names: keep them plain.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && !name.starts_with('.')
}

pub fn parse_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// Parses a callers file. Revoked callers are dropped.
pub fn parse(text: &str) -> Result<Vec<Caller>> {
    let file: File = toml::from_str(text).context("not a callers file")?;
    let mut out: Vec<Caller> = Vec::new();
    for e in file.caller {
        let n = &e.name;
        if !name_ok(n) {
            bail!("caller {n:?}: a name is letters, digits, '-', '_' and '.' (at most 64)");
        }
        if out.iter().any(|c| &c.name == n) {
            bail!("caller {n}: named twice");
        }
        let secret_sha256 = match e.secret_sha256 {
            Some(h) => {
                let h = h.trim().to_ascii_lowercase();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("caller {n}: secret_sha256 is 64 hex digits (sha256sum of the secret)");
                }
                Some(h)
            }
            None => None,
        };
        let from = e
            .from
            .iter()
            .map(|s| {
                parse_net(s)
                    .with_context(|| format!("caller {n}: {s} is not an address or a network"))
            })
            .collect::<Result<Vec<_>>>()?;
        if secret_sha256.is_none() && from.is_empty() {
            bail!("caller {n}: needs secret_sha256, from, or both");
        }
        let mut managed = false;
        for m in &e.modes {
            match Mode::parse(m) {
                Some(Mode::Managed) => managed = true,
                Some(Mode::Unmanaged) => {}
                None => bail!("caller {n}: mode {m}: managed or unmanaged"),
            }
        }
        if e.revoked {
            continue;
        }
        out.push(Caller {
            name: n.clone(),
            secret_sha256,
            from,
            managed,
            scope: Scope {
                repos: e.repos.iter().map(|r| r.to_ascii_lowercase()).collect(),
                branches: e.branches,
                read_only: e.read_only,
                rate_per_minute: e.rate_per_minute,
            },
        });
    }
    Ok(out)
}

pub fn load(path: &Path) -> Result<Vec<Caller>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("GITGATE_CALLERS_FILE {}", path.display()))?;
    parse(&text).with_context(|| format!("GITGATE_CALLERS_FILE {}", path.display()))
}

pub fn sha256_hex(s: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn eq_ct(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Who is calling: the caller whose secret was presented (and whose networks, if it lists any, hold `ip`), else the first
/// secretless caller whose networks hold `ip` (as before named callers, an admitted address needs no secret, and a
/// secret that matches nobody is ignored).
pub fn identify<'a>(callers: &'a [Caller], ip: IpAddr, secret: Option<&str>) -> Option<&'a Caller> {
    if let Some(s) = secret {
        let h = sha256_hex(s);
        // Every entry is compared, so the time taken does not depend on which one matches.
        let mut found = None;
        for c in callers {
            if let Some(want) = &c.secret_sha256
                && eq_ct(want.as_bytes(), h.as_bytes())
                && found.is_none()
            {
                found = Some(c);
            }
        }
        if let Some(c) = found {
            return (c.from.is_empty() || c.from.iter().any(|n| n.contains(&ip))).then_some(c);
        }
    }
    callers
        .iter()
        .find(|c| c.secret_sha256.is_none() && c.from.iter().any(|n| n.contains(&ip)))
}

/// The callers the mode-wide settings stand for: `managed` (admitted to both modes) and `unmanaged`.
pub fn from_mode_settings(
    managed_from: Vec<IpNet>,
    managed_secret: Option<&str>,
    unmanaged_from: Vec<IpNet>,
    unmanaged_secret: Option<&str>,
) -> Vec<Caller> {
    let mut out = Vec::new();
    for (name, managed, from, secret) in [
        ("managed", true, managed_from, managed_secret),
        ("unmanaged", false, unmanaged_from, unmanaged_secret),
    ] {
        // An address list and a secret admit independently (either one is enough), so each becomes its own entry.
        if let Some(s) = secret {
            out.push(Caller {
                name: name.into(),
                secret_sha256: Some(sha256_hex(s)),
                from: vec![],
                managed,
                scope: Scope::default(),
            });
        }
        if !from.is_empty() {
            out.push(Caller {
                name: name.into(),
                secret_sha256: None,
                from,
                managed,
                scope: Scope::default(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_identifies() {
        let a = sha256_hex("a-secret");
        let text = format!(
            r#"
[[caller]]
name = "agent-a"
secret_sha256 = "{a}"
modes = ["unmanaged"]
branches = ["agent/{{caller}}/*"]

[[caller]]
name = "ci"
from = ["10.1.0.0/16"]
modes = ["managed"]

[[caller]]
name = "bound"
secret_sha256 = "{b}"
from = ["192.168.1.5"]

[[caller]]
name = "gone"
secret_sha256 = "{c}"
revoked = true
"#,
            b = sha256_hex("b-secret"),
            c = sha256_hex("c-secret"),
        );
        let cs = parse(&text).unwrap();
        assert_eq!(cs.len(), 3);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let who = |i: &str, s: Option<&str>| identify(&cs, ip(i), s).map(|c| c.name.as_str());
        assert_eq!(who("8.8.8.8", Some("a-secret")), Some("agent-a"));
        assert_eq!(who("10.1.2.3", None), Some("ci"));
        assert_eq!(
            who("10.1.2.3", Some("wrong")),
            Some("ci"),
            "address still identifies"
        );
        assert_eq!(
            who("10.1.2.3", Some("a-secret")),
            Some("agent-a"),
            "a secret wins"
        );
        assert_eq!(who("192.168.1.5", Some("b-secret")), Some("bound"));
        assert_eq!(
            who("192.168.1.6", Some("b-secret")),
            None,
            "bound to its address"
        );
        assert_eq!(who("8.8.8.8", Some("c-secret")), None, "revoked");
        assert_eq!(who("8.8.8.8", None), None);
        assert!(cs[1].may(Mode::Managed) && !cs[0].may(Mode::Managed));
        assert!(cs[0].may(Mode::Unmanaged));
        assert_eq!(cs[0].scope.branches, ["agent/{caller}/*"]);
    }

    #[test]
    fn refuses_bad_files() {
        for bad in [
            "[[caller]]\nname = \"x\"\n",
            "[[caller]]\nname = \"a b\"\nfrom = [\"1.2.3.4\"]\n",
            "[[caller]]\nname = \"x\"\nsecret_sha256 = \"abc\"\n",
            "[[caller]]\nname = \"x\"\nfrom = [\"nope\"]\n",
            "[[caller]]\nname = \"x\"\nfrom = [\"1.2.3.4\"]\nmodes = [\"root\"]\n",
            "[[caller]]\nname = \"x\"\nfrom = [\"1.2.3.4\"]\nsurprise = 1\n",
            "[[caller]]\nname = \"x\"\nfrom = [\"1.2.3.4\"]\n[[caller]]\nname = \"x\"\nfrom = [\"1.2.3.5\"]\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mode_settings_become_callers() {
        let cs = from_mode_settings(
            vec!["10.0.0.0/8".parse().unwrap()],
            Some("m"),
            vec![],
            Some("u"),
        );
        let ip = "10.0.0.1".parse().unwrap();
        assert_eq!(identify(&cs, ip, None).unwrap().name, "managed");
        assert!(identify(&cs, ip, None).unwrap().managed);
        let other = "8.8.8.8".parse().unwrap();
        assert_eq!(identify(&cs, other, Some("u")).unwrap().name, "unmanaged");
        assert!(!identify(&cs, other, Some("u")).unwrap().managed);
        assert_eq!(identify(&cs, other, Some("m")).unwrap().name, "managed");
    }
}
