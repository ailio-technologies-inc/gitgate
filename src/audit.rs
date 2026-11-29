//! The push audit log: one JSON record per push, whatever became of it.
//!
//! Every record goes to the log under the target `gitgate::audit`. Optionally it is also appended to a file
//! (`GITGATE_AUDIT_FILE`, JSON lines) and posted to a webhook (`GITGATE_AUDIT_WEBHOOK`, signed with HMAC-SHA256 when
//! `GITGATE_AUDIT_WEBHOOK_SECRET` is set). Sinks are fed through bounded queues: a slow sink drops records (counted in
//! `gitgate_audit_dropped_total`) rather than slowing a push.

use crate::upstream::{HttpClient, full};
use serde::Serialize;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncWriteExt, sync::mpsc};

/// One ref of a push.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Ref {
    #[serde(rename = "ref")]
    pub reference: String,
    pub old: String,
    pub new: String,
    /// `forwarded`, `refused`, or `evaluated` (a rule in report-only mode would have refused it).
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the upstream said: `ok`, `ng`, or absent when it said nothing about this ref.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_reason: Option<String>,
}

/// One push.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub time: String,
    pub request_id: String,
    pub caller: String,
    pub ip: String,
    pub mode: &'static str,
    pub repo: String,
    /// `forwarded` or `refused` (by gitgate, before a byte went upstream).
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `accepted`, `rejected`, `partial`, `refused` or `failed`. See [`outcome`].
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpack: Option<String>,
    pub refs: Vec<Ref>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub ms: u64,
}

/// One Git LFS upload batch: the objects a caller asked to upload, and what gitgate did with the request. Its `kind`
/// (`lfs_batch`) tells it apart from a push record, which has none.
#[derive(Debug, Clone, Serialize)]
pub struct LfsBatch {
    pub kind: &'static str,
    pub time: String,
    pub request_id: String,
    pub caller: String,
    pub ip: String,
    pub mode: &'static str,
    pub repo: String,
    pub operation: &'static str,
    /// How many objects the batch named, and their total declared size in bytes.
    pub objects: usize,
    pub bytes: u64,
    /// How many of them gitgate refused.
    pub refused: usize,
    /// `forwarded`, `partial` (some objects refused, the rest forwarded), `refused` (nothing went upstream) or `failed`
    /// (the upstream did not answer, or refused gitgate's credential).
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The upstream's status, when the batch went upstream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub ms: u64,
}

/// A push's outcome from its refs: all `ok` is accepted, none is rejected, some is partial; no report at all is failed.
pub fn outcome(refs: &[Ref], unpack_ok: bool) -> &'static str {
    let ok = refs.iter().filter(|r| r.upstream == Some("ok")).count();
    let told = refs.iter().filter(|r| r.upstream.is_some()).count();
    if told == 0 {
        "failed"
    } else if !unpack_ok {
        "rejected"
    } else if ok == refs.len() {
        "accepted"
    } else if ok == 0 {
        "rejected"
    } else {
        "partial"
    }
}

pub struct Audit {
    file: Option<mpsc::Sender<String>>,
    hook: Option<mpsc::Sender<String>>,
    pub dropped: AtomicU64,
}

#[derive(Debug, Clone, Default)]
pub struct Sinks {
    pub file: Option<PathBuf>,
    pub webhook: Option<String>,
    pub webhook_secret: Option<String>,
}

impl Audit {
    /// Starts the sink tasks (inside a Tokio runtime).
    pub fn start(sinks: &Sinks, client: HttpClient, user_agent: String) -> Audit {
        let file = sinks.file.clone().map(|path| {
            let (tx, mut rx) = mpsc::channel::<String>(4096);
            tokio::spawn(async move {
                let mut f = None;
                while let Some(line) = rx.recv().await {
                    if f.is_none() {
                        f = tokio::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .await
                            .map_err(|e| {
                                tracing::error!("GITGATE_AUDIT_FILE {}: {e}", path.display())
                            })
                            .ok();
                    }
                    if let Some(file) = &mut f
                        && let Err(e) = file.write_all(format!("{line}\n").as_bytes()).await
                    {
                        tracing::error!("GITGATE_AUDIT_FILE {}: {e}", path.display());
                        f = None;
                    }
                }
            });
            tx
        });
        let hook = sinks.webhook.clone().map(|url| {
            let (tx, mut rx) = mpsc::channel::<String>(1024);
            let secret = sinks.webhook_secret.clone();
            tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    post(&client, &url, secret.as_deref(), &user_agent, line).await;
                }
            });
            tx
        });
        Audit {
            file,
            hook,
            dropped: AtomicU64::new(0),
        }
    }

    pub fn record(&self, rec: &Record) {
        self.write(rec)
    }

    /// Records a Git LFS upload batch, through the same sinks as pushes.
    pub fn record_lfs(&self, rec: &LfsBatch) {
        self.write(rec);
    }

    /// Writes any record (a push [`Record`], an API write, an LFS batch) to every sink.
    pub fn write(&self, rec: &impl Serialize) {
        let line = serde_json::to_string(rec).unwrap_or_default();
        tracing::info!(target: "gitgate::audit", "{line}");
        for tx in [&self.file, &self.hook].into_iter().flatten() {
            if tx.try_send(line.clone()).is_err() {
                self.dropped.fetch_add(1, Relaxed);
            }
        }
    }
}

/// `sha256=<hex>`: HMAC-SHA256 of the body with the webhook secret, as GitHub signs its own webhooks.
pub fn signature(secret: &str, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, body);
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256={hex}")
}

async fn post(client: &HttpClient, url: &str, secret: Option<&str>, ua: &str, line: String) {
    for (attempt, wait) in [1u64, 2, 4, 0].into_iter().enumerate() {
        let mut req = hyper::Request::post(url)
            .header("content-type", "application/json")
            .header("user-agent", ua);
        if let Some(s) = secret {
            req = req.header("x-gitgate-signature-256", signature(s, line.as_bytes()));
        }
        let Ok(req) = req.body(full(line.clone())) else {
            return;
        };
        match tokio::time::timeout(Duration::from_secs(10), client.request(req)).await {
            Ok(Ok(res)) if res.status().is_success() => return,
            Ok(Ok(res)) => tracing::warn!(status = res.status().as_u16(), attempt, "audit webhook"),
            Ok(Err(e)) => tracing::warn!(attempt, "audit webhook: {e}"),
            Err(_) => tracing::warn!(attempt, "audit webhook: timed out"),
        }
        if wait == 0 {
            tracing::error!("audit webhook: giving up on a record");
            return;
        }
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// RFC 3339 in UTC with milliseconds, e.g. `2026-11-29T10:04:05.123Z`.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_time() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_795_950_245_123);
        assert_eq!(rfc3339(t), "2026-11-29T11:04:05.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(rfc3339(leap), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn outcomes() {
        let r = |up: Option<&'static str>| Ref {
            reference: "refs/heads/x".into(),
            old: String::new(),
            new: String::new(),
            decision: "forwarded",
            reason: None,
            upstream: up,
            upstream_reason: None,
        };
        assert_eq!(outcome(&[r(Some("ok")), r(Some("ok"))], true), "accepted");
        assert_eq!(outcome(&[r(Some("ok")), r(Some("ng"))], true), "partial");
        assert_eq!(outcome(&[r(Some("ng"))], true), "rejected");
        assert_eq!(outcome(&[r(None)], true), "failed");
        assert_eq!(outcome(&[r(Some("ok"))], false), "rejected");
    }

    #[test]
    fn signs_like_github() {
        // The example from GitHub's webhook documentation.
        assert_eq!(
            signature("It's a Secret to Everybody", b"Hello, World!"),
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
        );
    }
}
