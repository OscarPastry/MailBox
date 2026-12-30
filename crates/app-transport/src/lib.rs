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
    Onion(String),
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("packet too large ({0} bytes)")]
    TooLarge(usize),
    #[error("address not supported by this transport")]
    UnsupportedAddress,
    #[error("no transport available")]
    Unavailable,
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

/// Routes are configured explicitly for one contact. Development TCP is
/// never a fallback for an onion address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Tor,
    Mesh,
    Mailbox,
    DevTcp,
}

#[derive(Default)]
pub struct TransportManager {
    routes: Vec<(Priority, Box<dyn Transport>, PeerAddress)>,
}

impl TransportManager {
    pub fn register(
        &mut self,
        priority: Priority,
        transport: Box<dyn Transport>,
        peer: PeerAddress,
    ) -> Result<(), TransportError> {
        let dev = priority == Priority::DevTcp;
        if dev != matches!(peer, PeerAddress::Tcp(_))
            || self
                .routes
                .iter()
                .any(|(kind, _, _)| (*kind == Priority::DevTcp) != dev)
        {
            return Err(TransportError::UnsupportedAddress);
        }
        self.routes.push((priority, transport, peer));
        self.routes.sort_by_key(|route| route.0);
        Ok(())
    }

    pub async fn send(&self, packet: &[u8]) -> Result<(), TransportError> {
        let mut error = if self.routes.is_empty() {
            TransportError::UnsupportedAddress
        } else {
            TransportError::Unavailable
        };
        for (_, transport, peer) in &self.routes {
            if !transport.available() {
                continue;
            }
            match transport.send(peer, packet).await {
                Ok(()) => return Ok(()),
                Err(e @ TransportError::TooLarge(_)) => return Err(e),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    pub fn subscribe(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        let (tx, rx) = mpsc::channel(64);
        let mut active = false;
        for (_, transport, _) in &self.routes {
            if let Some(mut input) = transport.subscribe() {
                active = true;
                let tx = tx.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tx.closed() => break,
                            frame = input.recv() => {
                                let Some(frame) = frame else { break };
                                if tx.send(frame).await.is_err() { break }
                            }
                        }
                    }
                });
            }
        }
        active.then_some(rx)
    }
}

#[cfg(test)]
mod manager_tests {
    use super::*;
    struct Stub(
        &'static str,
        mpsc::UnboundedSender<&'static str>,
        std::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    );
    #[async_trait::async_trait]
    impl Transport for Stub {
        fn name(&self) -> &'static str {
            self.0
        }
        fn available(&self) -> bool {
            self.0 != "stopped"
        }
        fn subscribe(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
            self.2.lock().unwrap().take()
        }
        async fn send(&self, _: &PeerAddress, packet: &[u8]) -> Result<(), TransportError> {
            assert_eq!(packet, b"sealed");
            self.1.send(self.0).unwrap();
            if self.0 == "tor" {
                return Err(TransportError::Io(std::io::Error::other("offline")));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn prefers_tor_then_mesh_and_never_downgrades_to_dev_tcp() {
        let mut manager = TransportManager::default();
        let (tx, mut rx) = mpsc::unbounded_channel();
        for (priority, name) in [
            (Priority::Mailbox, "mailbox"),
            (Priority::Mesh, "mesh"),
            (Priority::Tor, "tor"),
        ] {
            manager
                .register(
                    priority,
                    Box::new(Stub(name, tx.clone(), Default::default())),
                    PeerAddress::Onion("peer".into()),
                )
                .unwrap();
        }
        assert!(
            manager
                .register(
                    Priority::DevTcp,
                    Box::new(Stub("tcp", tx, Default::default())),
                    PeerAddress::Tcp("127.0.0.1:7001".parse().unwrap())
                )
                .is_err()
        );
        manager.send(b"sealed").await.unwrap();
        assert_eq!(rx.try_recv().unwrap(), "tor");
        assert_eq!(rx.try_recv().unwrap(), "mesh");
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn unavailable_routes_are_distinct_from_missing_routes() {
        let mut manager = TransportManager::default();
        assert!(matches!(
            manager.send(b"sealed").await,
            Err(TransportError::UnsupportedAddress)
        ));
        let (tx, _rx) = mpsc::unbounded_channel();
        manager
            .register(
                Priority::Tor,
                Box::new(Stub("stopped", tx, Default::default())),
                PeerAddress::Onion("peer".into()),
            )
            .unwrap();
        assert!(matches!(
            manager.send(b"sealed").await,
            Err(TransportError::Unavailable)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn forwards_both_routes_until_the_last_closes() {
        let mut manager = TransportManager::default();
        let (tx, _rx) = mpsc::unbounded_channel();
        let (tor, tor_rx) = mpsc::channel(1);
        let (mesh, mesh_rx) = mpsc::channel(1);
        for (priority, input) in [(Priority::Tor, tor_rx), (Priority::Mesh, mesh_rx)] {
            manager
                .register(
                    priority,
                    Box::new(Stub("route", tx.clone(), Some(input).into())),
                    PeerAddress::Onion("peer".into()),
                )
                .unwrap();
        }
        let mut incoming = manager.subscribe().unwrap();
        assert!(manager.subscribe().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tor.send(vec![1]).await.unwrap();
            drop(tor);
            assert_eq!(incoming.recv().await, Some(vec![1]));
            mesh.send(vec![2]).await.unwrap();
            drop(mesh);
            assert_eq!(incoming.recv().await, Some(vec![2]));
            assert_eq!(incoming.recv().await, None);
        })
        .await
        .unwrap();
    }
}
