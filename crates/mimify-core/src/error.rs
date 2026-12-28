use thiserror::Error;

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("plugin not found: {0}")]
    NotFound(String),
    #[error("plugin error: {0}")]
    Failed(String),
}

#[derive(Debug, Error)]
pub enum MimifyError {
    #[error("invalid strategy: {0}")]
    InvalidStrategy(String),
    #[error("toml parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("strategy not found: {0}")]
    StrategyNotFound(String),
    #[error("payload error: {0}")]
    Payload(#[from] mimify_payloads::PayloadError),
    #[error("plugin error: {0}")]
    Plugin(#[from] PluginError),
    #[error("unsupported: {0}")]
    Unsupported(String),
}
