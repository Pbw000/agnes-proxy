//! Binary entry point: configuration, logging, bootstrap and serve.

use agnes_proxy::app;
use agnes_proxy::config::{Config, ConfigError};
use agnes_proxy::error::StartupError;
use tracing_subscriber::EnvFilter;

#[derive(Debug, thiserror::Error)]
enum MainError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Startup(#[from] StartupError),
}

#[allow(clippy::result_large_err)]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), MainError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "agnes_proxy=info,info".into()),
        )
        .with_target(false)
        .init();

    let cfg = Config::load()?;
    let st = app::AppState::bootstrap(cfg).await?;
    app::serve(st).await?;
    Ok(())
}
