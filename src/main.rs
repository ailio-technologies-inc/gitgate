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
    let _ = dotenvy::dotenv();
    let cfg = Config::from_env()?;
    let filter = tracing_subscriber::EnvFilter::try_from_env("GITGATE_LOG")
        .unwrap_or_else(|_| "info".into());
    if cfg.log_json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    if cfg.managed.from.is_empty()
        && cfg.managed.secret.is_none()
        && cfg.unmanaged.from.is_empty()
        && cfg.unmanaged.secret.is_none()
    {
        tracing::warn!(
            "no caller is admitted: set GITGATE_MANAGED_FROM/_SECRET or GITGATE_UNMANAGED_FROM/_SECRET"
        );
    }
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(listen = %cfg.listen, upstream = %cfg.upstream, credential = ?cfg.credential, "gitgate listening");
    let state = Arc::new(State::new(cfg));
    gitgate::serve(listener, state, async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        tracing::info!("shutting down");
    })
    .await;
    Ok(())
}
