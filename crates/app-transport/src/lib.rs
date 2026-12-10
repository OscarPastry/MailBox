//! Transports move already-sealed packets. They never see plaintext: the
//! caller encrypts first, then picks a transport.
#![forbid(unsafe_code)]

mod tcp;

pub use tcp::TcpTransport;

use std::net::SocketAddr;

use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAddress {
    /// Plain TCP, for local development only.
    Tcp(SocketAddr),
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("packet too large ({0} bytes)")]
    TooLarge(usize),
    #[error("address not supported by this transport")]
    UnsupportedAddress,
}

/// `async_trait` boxes the returned futures so the trait stays object-safe:
/// the transport manager will hold `Vec<Box<dyn Transport>>`, which native
/// `async fn` in traits does not allow yet.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    fn name(&self) -> &'static str;
    fn available(&self) -> bool;
    async fn send(&self, to: &PeerAddress, sealed_packet: &[u8]) -> Result<(), TransportError>;
    /// Stream of incoming packets. There is one receiver per transport, so
    /// this returns `Some` only on the first call.
    fn subscribe(&self) -> Option<mpsc::Receiver<Vec<u8>>>;
}
