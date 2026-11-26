pub mod config;
pub mod discovery;
pub mod pairing_auth;
pub mod protocol;
pub mod qr;
pub mod storage;
pub mod transfer_engine;
pub mod wifi_direct;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Authentication/Pairing error: {0}")]
    Auth(String),

    #[error("Peer unauthorized: {0}")]
    Unauthorized(String),

    #[error("Network/Transport error: {0}")]
    Network(String),

    #[error("Discovery error: {0}")]
    Discovery(String),

    #[error("Transfer cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, CoreError>;
