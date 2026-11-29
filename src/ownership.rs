//! Branch ownership for unmanaged pushes: a caller may only update branches it created through gitgate.
//!
//! The ledger records, per `owner/repo` and branch, which caller created the branch, when, and in which request. It lives
//! in `ownership.redb` in the state directory (`GITGATE_STATE_DIR`), an embedded ACID store.
//!
//! - One gitgate process per state directory. redb locks the file, so a second process (another replica pointed at the
//!   same volume, say) fails to open it and stops at startup instead of keeping a second, diverging ledger. That is how
//!   multi-replica misuse is caught.
//! - A claim is made before the push is forwarded and released if the upstream does not accept the ref. Each check and
//!   claim is one write transaction (compare-and-set), and redb runs one write transaction at a time, so two concurrent
//!   first pushes of the same branch by different callers cannot both pass: one claims it, the other sees it taken.
//! - The refs of one push are reserved together (`reserve_all`), all or nothing, because a push is refused whole if any
//!   of its refs is refused.

use anyhow::{Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, backends::InMemoryBackend};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Key: (`owner/repo`, branch). Value: a [`Claim`] as JSON.
const CLAIMS: TableDefinition<(&str, &str), &str> = TableDefinition::new("claims");

/// Who holds a branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// The caller that created the branch.
    pub caller: String,
    /// When it was claimed, in unix seconds.
    pub since: u64,
    /// The request that claimed it, to find the push in the logs and the audit log.
    pub request_id: String,
}

/// The outcome of reserving one branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reserve {
    /// It was unclaimed and is now the caller's.
    New,
    /// The caller already holds it.
    Yours,
    /// Another caller holds it; nothing was changed.
    Taken(Claim),
}

/// The ownership ledger. Cheap to clone: clones share one database.
#[derive(Clone)]
pub struct Ledger {
    db: Arc<Database>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Ledger {
    /// Opens (or creates) `ownership.redb` in `dir`, creating `dir` if needed. Fails if another process has it open.
    pub fn open(dir: &Path) -> Result<Ledger> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("state directory {}", dir.display()))?;
        let path = dir.join("ownership.redb");
        let db = Database::create(&path).with_context(|| {
            format!(
                "ownership ledger {} (one gitgate process per state directory)",
                path.display()
            )
        })?;
        Self::init(db)
    }

    /// A ledger that lives in memory only, for tests.
    pub fn in_memory() -> Result<Ledger> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        Self::init(db)
    }

    /// Creates the table, so reads on a fresh ledger find it.
    fn init(db: Database) -> Result<Ledger> {
        let tx = db.begin_write()?;
        tx.open_table(CLAIMS)?;
        tx.commit()?;
        Ok(Ledger { db: Arc::new(db) })
    }

    /// Runs blocking redb work off the async runtime.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Database) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .context("ownership ledger task")?
    }

    /// Who holds `branch` in `repo`, if anyone.
    pub async fn owner(&self, repo: &str, branch: &str) -> Result<Option<Claim>> {
        let (repo, branch) = (repo.to_owned(), branch.to_owned());
        self.run(move |db| {
            let tx = db.begin_read()?;
            let table = tx.open_table(CLAIMS)?;
            let claim = table.get((repo.as_str(), branch.as_str()))?;
            claim.map(|v| decode(v.value())).transpose()
        })
        .await
    }

    /// Claims `branch` in `repo` for `caller` unless someone else holds it.
    pub async fn reserve(
        &self,
        repo: &str,
        branch: &str,
        caller: &str,
        request_id: &str,
    ) -> Result<Reserve> {
        let mut out = self
            .reserve_all(&[(repo, branch)], caller, request_id)
            .await?;
        Ok(out.remove(0))
    }

    /// Claims every `(repo, branch)` of one push for `caller` in one transaction, all or nothing: if any is held by
    /// someone else, nothing is written. The result has one entry per item, in order.
    pub async fn reserve_all(
        &self,
        items: &[(&str, &str)],
        caller: &str,
        request_id: &str,
    ) -> Result<Vec<Reserve>> {
        let items: Vec<(String, String)> = items
            .iter()
            .map(|(r, b)| (r.to_string(), b.to_string()))
            .collect();
        let claim = Claim {
            caller: caller.to_owned(),
            since: now(),
            request_id: request_id.to_owned(),
        };
        self.run(move |db| {
            let tx = db.begin_write()?;
            let mut out = Vec::with_capacity(items.len());
            {
                let mut table = tx.open_table(CLAIMS)?;
                for (repo, branch) in &items {
                    let held = table
                        .get((repo.as_str(), branch.as_str()))?
                        .map(|v| decode(v.value()))
                        .transpose()?;
                    out.push(match held {
                        None => Reserve::New,
                        Some(c) if c.caller == claim.caller => Reserve::Yours,
                        Some(c) => Reserve::Taken(c),
                    });
                }
                if out.iter().any(|r| matches!(r, Reserve::Taken(_))) {
                    drop(table);
                    tx.abort()?;
                    return Ok(out);
                }
                let value = serde_json::to_string(&claim)?;
                for ((repo, branch), r) in items.iter().zip(&out) {
                    if *r == Reserve::New {
                        table.insert((repo.as_str(), branch.as_str()), value.as_str())?;
                    }
                }
            }
            tx.commit()?;
            Ok(out)
        })
        .await
    }

    /// Removes the claim on `branch` in `repo` if `caller` holds it; true if it was removed. Used to undo a reservation
    /// whose push the upstream rejected, and when an owner deletes its own branch.
    pub async fn release(&self, repo: &str, branch: &str, caller: &str) -> Result<bool> {
        let (repo, branch, caller) = (repo.to_owned(), branch.to_owned(), caller.to_owned());
        self.run(move |db| {
            let tx = db.begin_write()?;
            let removed = {
                let mut table = tx.open_table(CLAIMS)?;
                let key = (repo.as_str(), branch.as_str());
                let held = table.get(key)?.map(|v| decode(v.value())).transpose()?;
                match held {
                    Some(c) if c.caller == caller => {
                        table.remove(key)?;
                        true
                    }
                    _ => false,
                }
            };
            if removed {
                tx.commit()?;
            } else {
                tx.abort()?;
            }
            Ok(removed)
        })
        .await
    }

    /// Every claim as `(repo, branch, claim)`, sorted, optionally for one repo only. For an operator view.
    pub async fn list(&self, repo: Option<&str>) -> Result<Vec<(String, String, Claim)>> {
        let repo = repo.map(str::to_owned);
        self.run(move |db| {
            let tx = db.begin_read()?;
            let table = tx.open_table(CLAIMS)?;
            let mut out = Vec::new();
            let range = match &repo {
                Some(r) => table.range((r.as_str(), "")..)?,
                None => table.range(..)?,
            };
            for entry in range {
                let (k, v) = entry?;
                let (r, b) = k.value();
                if repo.as_deref().is_some_and(|want| want != r) {
                    break;
                }
                out.push((r.to_owned(), b.to_owned(), decode(v.value())?));
            }
            Ok(out)
        })
        .await
    }
}

fn decode(s: &str) -> Result<Claim> {
    serde_json::from_str(s).context("ownership ledger: unreadable claim")
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = "acme/widgets";

    #[tokio::test]
    async fn reserve_yours_taken() {
        let l = Ledger::in_memory().unwrap();
        assert_eq!(l.owner(R, "feat").await.unwrap(), None);
        assert_eq!(l.reserve(R, "feat", "a", "r1").await.unwrap(), Reserve::New);
        assert_eq!(
            l.reserve(R, "feat", "a", "r2").await.unwrap(),
            Reserve::Yours
        );
        let Reserve::Taken(c) = l.reserve(R, "feat", "b", "r3").await.unwrap() else {
            panic!("expected taken");
        };
        assert_eq!((c.caller.as_str(), c.request_id.as_str()), ("a", "r1"));
        assert!(c.since > 0);
        assert_eq!(l.owner(R, "feat").await.unwrap(), Some(c));
        // The same branch name in another repo is a different branch.
        assert_eq!(
            l.reserve("acme/other", "feat", "b", "r4").await.unwrap(),
            Reserve::New
        );
    }

    #[tokio::test]
    async fn reserve_all_is_all_or_nothing() {
        let l = Ledger::in_memory().unwrap();
        l.reserve(R, "held", "b", "r0").await.unwrap();
        l.reserve(R, "mine", "a", "r0").await.unwrap();
        let out = l
            .reserve_all(&[(R, "x"), (R, "mine"), (R, "held")], "a", "r1")
            .await
            .unwrap();
        assert_eq!(out[0], Reserve::New);
        assert_eq!(out[1], Reserve::Yours);
        assert!(matches!(&out[2], Reserve::Taken(c) if c.caller == "b"));
        assert_eq!(l.owner(R, "x").await.unwrap(), None, "nothing written");

        let out = l
            .reserve_all(&[(R, "x"), (R, "y"), (R, "mine")], "a", "r2")
            .await
            .unwrap();
        assert_eq!(out, [Reserve::New, Reserve::New, Reserve::Yours]);
        assert_eq!(l.owner(R, "y").await.unwrap().unwrap().request_id, "r2");
        assert_eq!(
            l.owner(R, "mine").await.unwrap().unwrap().request_id,
            "r0",
            "an existing claim is kept as it was"
        );
    }

    #[tokio::test]
    async fn release_only_by_the_holder() {
        let l = Ledger::in_memory().unwrap();
        l.reserve(R, "feat", "a", "r1").await.unwrap();
        assert!(!l.release(R, "feat", "b").await.unwrap());
        assert!(l.owner(R, "feat").await.unwrap().is_some());
        assert!(l.release(R, "feat", "a").await.unwrap());
        assert_eq!(l.owner(R, "feat").await.unwrap(), None);
        assert!(!l.release(R, "feat", "a").await.unwrap(), "already gone");
        assert_eq!(l.reserve(R, "feat", "b", "r2").await.unwrap(), Reserve::New);
    }

    #[tokio::test]
    async fn lists_by_repo() {
        let l = Ledger::in_memory().unwrap();
        l.reserve("acme/a", "x", "c1", "r").await.unwrap();
        l.reserve("acme/b", "y", "c2", "r").await.unwrap();
        l.reserve("acme/b", "z", "c1", "r").await.unwrap();
        l.reserve("acme/bb", "w", "c1", "r").await.unwrap();
        let all = l.list(None).await.unwrap();
        assert_eq!(all.len(), 4);
        let b: Vec<_> = l
            .list(Some("acme/b"))
            .await
            .unwrap()
            .into_iter()
            .map(|(r, b, c)| (r, b, c.caller))
            .collect();
        assert_eq!(
            b,
            [
                ("acme/b".into(), "y".into(), "c2".into()),
                ("acme/b".into(), "z".into(), "c1".into())
            ]
        );
        assert!(l.list(Some("acme/none")).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        {
            let l = Ledger::open(&state).unwrap();
            l.reserve(R, "feat", "a", "r1").await.unwrap();
        }
        let l = Ledger::open(&state).unwrap();
        let c = l.owner(R, "feat").await.unwrap().unwrap();
        assert_eq!((c.caller.as_str(), c.request_id.as_str()), ("a", "r1"));
        assert!(matches!(
            l.reserve(R, "feat", "b", "r2").await.unwrap(),
            Reserve::Taken(_)
        ));
    }

    #[tokio::test]
    async fn a_second_open_fails() {
        let dir = tempfile::tempdir().unwrap();
        let _l = Ledger::open(dir.path()).unwrap();
        assert!(Ledger::open(dir.path()).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_pushes_have_one_winner() {
        let l = Ledger::in_memory().unwrap();
        let tasks: Vec<_> = (0..20)
            .map(|i| {
                let l = l.clone();
                tokio::spawn(async move {
                    l.reserve(R, "race", &format!("c{i}"), &format!("r{i}"))
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut new = 0;
        for t in tasks {
            match t.await.unwrap() {
                Reserve::New => new += 1,
                Reserve::Taken(_) => {}
                Reserve::Yours => panic!("every caller is different"),
            }
        }
        assert_eq!(new, 1);
    }
}
