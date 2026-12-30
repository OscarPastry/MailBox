//! Plain TCP on localhost, for development only: it exposes IP addresses.
//! Frame = u32 big-endian length + packet. One connection per packet.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use app_proto::MAX_PACKET_LEN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::{PeerAddress, Transport, TransportError};

/// A peer that stalls mid-frame (or never sends) is cut off after this.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

pub struct TcpTransport {
    local: SocketAddr,
    // A plain std Mutex is fine here: it is only touched once, in `subscribe`,
    // and never held across an `.await`.
    incoming: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl TcpTransport {
    /// Listen on `addr` and start accepting frames in a background task.
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while !tx.is_closed() {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(read_frames(stream, tx.clone()));
                    }
                    // e.g. out of file descriptors: back off, keep listening.
                    Err(e) => {
                        eprintln!("tcp: accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self {
            local,
            incoming: Mutex::new(Some(rx)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

/// Forward frames until the peer closes, sends garbage, or exceeds the size
/// limit. The length is checked before the buffer is allocated.
async fn read_frames(mut stream: TcpStream, tx: mpsc::Sender<Vec<u8>>) {
    loop {
        let Ok(Ok(len)) = timeout(READ_TIMEOUT, stream.read_u32()).await else {
            return;
        };
        let Ok(len) = usize::try_from(len) else {
            return;
        };
        if len > MAX_PACKET_LEN {
            eprintln!("tcp: dropping oversized frame ({len} bytes)");
            return;
        }
        let mut buf = vec![0u8; len];
        let read = timeout(READ_TIMEOUT, stream.read_exact(&mut buf)).await;
        if !matches!(read, Ok(Ok(_))) || tx.send(buf).await.is_err() {
            return;
        }
    }
}

#[async_trait::async_trait]
impl Transport for TcpTransport {
    fn name(&self) -> &'static str {
        "tcp-dev"
    }

    fn available(&self) -> bool {
        true
    }

    async fn send(&self, to: &PeerAddress, sealed_packet: &[u8]) -> Result<(), TransportError> {
        let PeerAddress::Tcp(addr) = to else {
            return Err(TransportError::UnsupportedAddress);
        };
        let len = u32::try_from(sealed_packet.len())
            .ok()
            .filter(|l| *l as usize <= MAX_PACKET_LEN)
            .ok_or(TransportError::TooLarge(sealed_packet.len()))?;
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_u32(len).await?;
        stream.write_all(sealed_packet).await?;
        stream.shutdown().await?;
        Ok(())
    }

    fn subscribe(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.incoming.lock().ok()?.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pair() -> (TcpTransport, TcpTransport) {
        let any = "127.0.0.1:0".parse().unwrap();
        (
            TcpTransport::bind(any).await.unwrap(),
            TcpTransport::bind(any).await.unwrap(),
        )
    }

    #[tokio::test]
    async fn delivers_packets() {
        let (a, b) = pair().await;
        let mut rx = b.subscribe().unwrap();
        assert!(b.subscribe().is_none());
        let to = PeerAddress::Tcp(b.local_addr());
        a.send(&to, b"one").await.unwrap();
        a.send(&to, b"").await.unwrap();
        let mut got = vec![rx.recv().await.unwrap(), rx.recv().await.unwrap()];
        got.sort();
        assert_eq!(got, vec![b"".to_vec(), b"one".to_vec()]);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_are_closed() {
        let (_a, b) = pair().await;
        let mut s = TcpStream::connect(b.local_addr()).await.unwrap();
        let mut byte = [0u8; 1];
        // The server hangs up (read returns 0) once READ_TIMEOUT passes.
        let n = timeout(READ_TIMEOUT * 2, s.read(&mut byte)).await;
        assert_eq!(n.unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_oversized() {
        let (a, b) = pair().await;
        let big = vec![0u8; MAX_PACKET_LEN + 1];
        assert!(matches!(
            a.send(&PeerAddress::Tcp(b.local_addr()), &big).await,
            Err(TransportError::TooLarge(_))
        ));
        // A raw peer claiming a huge frame is cut off without allocating it.
        let mut rx = b.subscribe().unwrap();
        let mut s = TcpStream::connect(b.local_addr()).await.unwrap();
        s.write_u32(u32::MAX).await.unwrap();
        drop(s);
        a.send(&PeerAddress::Tcp(b.local_addr()), b"ok")
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap(), b"ok");
    }
}
