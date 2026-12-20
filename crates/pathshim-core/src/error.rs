use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("registry error: {0}")]
    Registry(String),

    #[error("environment variable `{0}` is not set")]
    MissingEnv(&'static str),

    #[error("elevation cancelled by user")]
    ElevationCancelled,

    #[error("elevated helper failed (exit code {0})")]
    ElevationFailed(u32),

    #[error("missing shim runtime binary: {0}")]
    MissingShimRuntime(PathBuf),

    #[error("invalid path operation: {0}")]
    InvalidOperation(String),

    #[error("snapshot `{0}` failed integrity verification")]
    CorruptSnapshot(String),
}

impl Error {
    pub fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
