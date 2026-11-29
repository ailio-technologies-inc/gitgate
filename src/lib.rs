//! gitgate: a git smart-HTTP gateway that adds an upstream credential (a GitHub App or a token), so machines on a private
//! network clone, fetch and push without logins of their own, in one of two modes: managed (full access) or unmanaged
//! (no protected branches, no tags).
pub mod audit;
pub mod cache;
pub mod callers;
pub mod config;
pub mod content;
pub mod ghapi;
pub mod holds;
pub mod lfs;
pub mod limit;
pub mod metrics;
pub mod ownership;
pub mod pkt;
pub mod proxy;
pub mod report;
pub mod tls;
pub mod upstream;

use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto, graceful::GracefulShutdown},
};
use std::{future::Future, sync::Arc};
use tokio::net::TcpListener;

/// Serves on `listener` until `shutdown` resolves, then lets open requests finish. With a TLS certificate in `state`,
/// every connection is TLS (the handshake runs in the connection's own task, so a slow client holds up no one).
pub async fn serve(
    listener: TcpListener,
    state: Arc<proxy::State>,
    shutdown: impl Future<Output = ()>,
) {
    serve_live(listener, proxy::Live::new(state), shutdown).await
}

/// [`serve`] with a state that can be swapped while running ([`proxy::Live::reload`]): each request is served with the
/// state current when it arrives.
pub async fn serve_live(
    listener: TcpListener,
    live: Arc<proxy::Live>,
    shutdown: impl Future<Output = ()>,
) {
    let state = live.get();
    let graceful = GracefulShutdown::new();
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .keep_alive(true)
        .header_read_timeout(std::time::Duration::from_secs(30));
    if let Some((certs, _)) = &state.tls {
        let certs = certs.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                every.tick().await;
                certs.reload(true);
            }
        });
    }
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((tcp, peer)) = accepted else { continue };
                let _ = tcp.set_nodelay(true);
                let live = live.clone();
                let tls = state.tls.as_ref().map(|(_, a)| a.clone());
                let builder = builder.clone();
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let state = live.get();
                        async move { Ok::<_, std::convert::Infallible>(proxy::handle(state, peer, req).await) }
                    });
                    let done = match tls {
                        None => watcher.watch(builder.serve_connection(TokioIo::new(tcp), svc).into_owned()).await,
                        Some(acceptor) => {
                            let stream = match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp)).await {
                                Ok(Ok(s)) => s,
                                Ok(Err(e)) => return tracing::debug!(%peer, "TLS handshake: {e}"),
                                Err(_) => return tracing::debug!(%peer, "TLS handshake timed out"),
                            };
                            watcher.watch(builder.serve_connection(TokioIo::new(stream), svc).into_owned()).await
                        }
                    };
                    if let Err(e) = done {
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
