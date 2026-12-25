#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a PE file: {reason}")]
    NotPe { reason: String },

    #[error("truncated PE: need at least {needed} bytes, found {available}")]
    Truncated { needed: usize, available: usize },

    #[error("not implemented: {module}")]
    NotImplemented { module: &'static str },

    #[error("failed to encode JSON: {0}")]
    Json(#[from] serde_json::Error),
}
