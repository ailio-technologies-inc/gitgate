//! Approve-then-repush holds: an unmanaged push that a holdable rule refuses (by default: a protected branch) is recorded
//! as a hold bound to the exact update (repository, ref, old and new object ids, caller). An operator approves it (a managed
//! caller, `POST /holds/<id>/approve`), and the same push, re-sent, then passes once. A person stays in the loop without
//! handing the agent managed mode.
//!
//! Holds live in `holds.redb` in `GITGATE_STATE_DIR` (one gitgate process per directory, as for the ownership ledger). An
//! approval is good for 24 hours and for one push; a hold is used up when the upstream accepts the ref.

use anyhow::{Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, backends::InMemoryBackend};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const HOLDS: TableDefinition<&str, &str> = TableDefinition::new("holds");

/// How long an approval may wait for its push.
pub const APPROVAL_LIFE_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub id: String,
    pub repo: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub old: String,
    pub new: String,
    pub caller: String,
    /// Why the push was refused.
    pub reason: String,
    pub created: u64,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approved_at: Option<u64>,
    #[serde(default)]
    pub used: bool,
}

impl Hold {
    /// Approved, not used, and not stale.
    pub fn usable(&self, now: u64) -> bool {
        !self.used
            && self
                .approved_at
                .is_some_and(|at| now.saturating_sub(at) < APPROVAL_LIFE_SECS)
    }
}

/// A hold's id: the first 12 hex digits of SHA-256 over the exact update, so the same push always names the same hold.
pub fn id(repo: &str, reference: &str, old: &str, new: &str, caller: &str) -> String {
    let d = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{repo}\0{reference}\0{old}\0{new}\0{caller}").as_bytes(),
    );
    d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct Holds {
    db: Arc<Database>,
}

impl Holds {
    pub fn open(dir: &Path) -> Result<Holds> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("GITGATE_STATE_DIR {}", dir.display()))?;
        let path = dir.join("holds.redb");
        let db = Database::create(&path).with_context(|| {
            format!(
                "{} (one gitgate process per state directory)",
                path.display()
            )
        })?;
        Holds::init(db)
    }

    pub fn in_memory() -> Result<Holds> {
        Holds::init(Database::builder().create_with_backend(InMemoryBackend::new())?)
    }

    fn init(db: Database) -> Result<Holds> {
        let w = db.begin_write()?;
        w.open_table(HOLDS)?;
        w.commit()?;
        Ok(Holds { db: Arc::new(db) })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db)).await?
    }

    pub async fn get(&self, id: &str) -> Result<Option<Hold>> {
        let id = id.to_string();
        self.run(move |db| {
            let r = db.begin_read()?;
            let t = r.open_table(HOLDS)?;
            Ok(match t.get(id.as_str())? {
                Some(v) => Some(serde_json::from_str(v.value())?),
                None => None,
            })
        })
        .await
    }

    /// Records a hold for a refused update, or returns the one already recorded for it.
    pub async fn request(&self, h: Hold) -> Result<Hold> {
        self.run(move |db| {
            let w = db.begin_write()?;
            let out = {
                let mut t = w.open_table(HOLDS)?;
                let existing: Option<Hold> = match t.get(h.id.as_str())? {
                    Some(v) => Some(serde_json::from_str(v.value())?),
                    None => None,
                };
                match existing {
                    Some(e) => e,
                    None => {
                        t.insert(h.id.as_str(), serde_json::to_string(&h)?.as_str())?;
                        h
                    }
                }
            };
            w.commit()?;
            Ok(out)
        })
        .await
    }

    /// Approves a pending hold; `None` if there is none by that id. Approving again renews nothing once it is used.
    pub async fn approve(&self, id: &str, by: &str) -> Result<Option<Hold>> {
        let (id, by) = (id.to_string(), by.to_string());
        self.run(move |db| {
            let w = db.begin_write()?;
            let out = {
                let mut t = w.open_table(HOLDS)?;
                let found: Option<Hold> = match t.get(id.as_str())? {
                    Some(v) => Some(serde_json::from_str(v.value())?),
                    None => None,
                };
                match found {
                    Some(mut h) if !h.used => {
                        h.approved_by = Some(by);
                        h.approved_at = Some(now());
                        t.insert(id.as_str(), serde_json::to_string(&h)?.as_str())?;
                        Some(h)
                    }
                    other => other,
                }
            };
            w.commit()?;
            Ok(out)
        })
        .await
    }

    /// Marks a hold used (its push landed).
    pub async fn consume(&self, id: &str) -> Result<()> {
        let id = id.to_string();
        self.run(move |db| {
            let w = db.begin_write()?;
            {
                let mut t = w.open_table(HOLDS)?;
                let found: Option<Hold> = match t.get(id.as_str())? {
                    Some(v) => Some(serde_json::from_str(v.value())?),
                    None => None,
                };
                if let Some(mut h) = found {
                    h.used = true;
                    t.insert(id.as_str(), serde_json::to_string(&h)?.as_str())?;
                }
            }
            w.commit()?;
            Ok(())
        })
        .await
    }

    /// Holds not yet used, newest first.
    pub async fn open_holds(&self) -> Result<Vec<Hold>> {
        self.run(move |db| {
            let r = db.begin_read()?;
            let t = r.open_table(HOLDS)?;
            let mut out: Vec<Hold> = vec![];
            for e in t.iter()? {
                let (_, v) = e?;
                let h: Hold = serde_json::from_str(v.value())?;
                if !h.used {
                    out.push(h);
                }
            }
            out.sort_by_key(|h| std::cmp::Reverse(h.created));
            Ok(out)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(id: &str) -> Hold {
        Hold {
            id: id.into(),
            repo: "acme/web".into(),
            reference: "refs/heads/main".into(),
            old: "a".into(),
            new: "b".into(),
            caller: "agent-7".into(),
            reason: "protected".into(),
            created: now(),
            approved_by: None,
            approved_at: None,
            used: false,
        }
    }

    #[tokio::test]
    async fn request_approve_consume() {
        let h = Holds::in_memory().unwrap();
        let i = id("acme/web", "refs/heads/main", "a", "b", "agent-7");
        assert_eq!(i.len(), 12);
        assert_ne!(
            i,
            id("acme/web", "refs/heads/main", "a", "c", "agent-7"),
            "bound to the exact update"
        );
        let first = h.request(hold(&i)).await.unwrap();
        assert!(!first.usable(now()));
        let again = h
            .request(Hold {
                reason: "other".into(),
                ..hold(&i)
            })
            .await
            .unwrap();
        assert_eq!(again.reason, "protected", "the first record stays");
        assert_eq!(h.approve("nope", "ops").await.unwrap(), None);
        let ok = h.approve(&i, "ops").await.unwrap().unwrap();
        assert_eq!(ok.approved_by.as_deref(), Some("ops"));
        assert!(ok.usable(now()));
        assert!(!ok.usable(now() + APPROVAL_LIFE_SECS), "stale after a day");
        assert_eq!(h.open_holds().await.unwrap().len(), 1);
        h.consume(&i).await.unwrap();
        assert!(!h.get(&i).await.unwrap().unwrap().usable(now()), "once");
        assert!(h.open_holds().await.unwrap().is_empty());
        assert!(
            !h.approve(&i, "ops").await.unwrap().unwrap().usable(now()),
            "a used hold is not approved again"
        );
    }
}
