use anyhow::Result;
use gitgate::{config::Config, proxy::State};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--version" | "-V") => {
            println!("gitgate {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!(
                "gitgate {}: a git smart-HTTP gateway that adds the upstream credential.\n\n\
                 It takes no arguments: every setting is an environment variable (a .env file in the\n\
                 working directory is read first). See .env.example and {}.",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_HOMEPAGE"),
            );
            return Ok(());
        }
        Some(other) => anyhow::bail!("unknown argument {other}; gitgate takes none (try --help)"),
    }
    gitgate::config::load_dotenv()?;
    let cfg = Config::from_env()?;
    let filter = gitgate::config::setting("GITGATE_LOG")
        .and_then(|f| tracing_subscriber::EnvFilter::try_new(f).ok())
        .unwrap_or_else(|| "info".into());
    if cfg.log_json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    if cfg.callers.is_empty() {
        tracing::warn!(
            "no caller is admitted: set GITGATE_CALLERS_FILE, GITGATE_MANAGED_FROM/_SECRET or GITGATE_UNMANAGED_FROM/_SECRET"
        );
    }
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, upstream = %cfg.upstream, credential = ?cfg.credential, "gitgate listening");
    let live = gitgate::proxy::Live::new(Arc::new(State::try_new(cfg)?));
    // SIGHUP: read .env, the callers file and the TLS files again, and apply what may change while running.
    let hup_live = live.clone();
    tokio::spawn(async move {
        let mut hup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).expect("SIGHUP");
        while hup.recv().await.is_some() {
            let next = gitgate::config::load_dotenv().and_then(|_| Config::from_env());
            match next {
                Ok(cfg) => hup_live.reload(cfg),
                Err(e) => tracing::error!("reload refused, the running configuration stays: {e:#}"),
            }
        }
    });
    gitgate::serve_live(listener, live, async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        tracing::info!("shutting down");
    })
    .await;
    Ok(())
}
