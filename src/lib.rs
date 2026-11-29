//! gitgate: a git smart-HTTP gateway that adds an upstream credential (a GitHub App or a token), so machines on a private
//! network clone, fetch and push without logins of their own, in one of two modes: managed (full access) or unmanaged
//! (no protected branches, no tags).
pub mod audit;
pub mod callers;
pub mod config;
pub mod limit;
pub mod metrics;
pub mod ownership;
pub mod pkt;
pub mod proxy;
pub mod report;
pub mod upstream;

use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto, graceful::GracefulShutdown},
};
use std::{future::Future, sync::Arc};
use tokio::net::TcpListener;

/// Serves on `listener` until `shutdown` resolves, then lets open requests finish.
pub async fn serve(
    listener: TcpListener,
    state: Arc<proxy::State>,
    shutdown: impl Future<Output = ()>,
) {
    let graceful = GracefulShutdown::new();
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .keep_alive(true)
        .header_read_timeout(std::time::Duration::from_secs(30));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((tcp, peer)) = accepted else { continue };
                let _ = tcp.set_nodelay(true);
                let state = state.clone();
                let svc = service_fn(move |req| {
                    let state = state.clone();
                    async move { Ok::<_, std::convert::Infallible>(proxy::handle(state, peer, req).await) }
                });
                let conn = builder.serve_connection(TokioIo::new(tcp), svc).into_owned();
                let conn = graceful.watch(conn);
                tokio::spawn(async move {
                    if let Err(e) = conn.await {
                        tracing::debug!("connection: {e}");
                    }
                });
            }
            _ = &mut shutdown => break,
        }
    }
    if tokio::time::timeout(std::time::Duration::from_secs(60), graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("open requests still running after 60 s; stopping");
    }
}
