//! One onion service per profile and one isolated outbound client per chat.
use anyhow::{Context, Result, ensure};
use app_proto::MAX_PACKET_LEN;
use app_transport::{PeerAddress, Transport, TransportError};
use arti_client::{TorClient, TorClientConfig, config::TorClientConfigBuilder};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use safelog::DisplayRedacted;
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};
use tor_cell::relaycell::msg::Connected;
use tor_hscrypto::pk::HsId;
use tor_hsservice::{OnionServiceConfig, RunningOnionService, handle_rend_requests};
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

const PORT: u16 = 7001;
const DEADLINE: Duration = Duration::from_secs(90);
type Client = TorClient<PreferredRuntime>;

fn config(home: &Path) -> Result<TorClientConfig> {
    let base = home.canonicalize()?.join("arti");
    Ok(TorClientConfigBuilder::from_directories(base.join("state"), base.join("cache")).build()?)
}

fn service() -> Result<OnionServiceConfig> {
    Ok(OnionServiceConfig::builder()
        .nickname("messenger".parse()?)
        .build()?)
}

/// Generate the persistent service key without connecting to Tor.
pub fn init_address(home: &Path) -> Result<String> {
    let svc = Client::create_onion_service(&config(home)?, service()?)?;
    let id = svc.generate_identity_key(Default::default())?;
    Ok(id.display_unredacted().to_string())
}

pub fn validate(address: &str) -> Result<()> {
    let id = address
        .parse::<HsId>()
        .context("expected a v3 onion address")?;
    ensure!(
        id.display_unredacted().to_string() == address,
        "expected a canonical onion address"
    );
    Ok(())
}

pub struct TorTransport {
    client: Arc<Client>,
    peer: String,
    _service: Arc<RunningOnionService>,
    incoming: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    listener: tokio::task::JoinHandle<()>,
}

impl Drop for TorTransport {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl TorTransport {
    pub async fn launch(home: &Path, local: &str, peer: &str) -> Result<Self> {
        validate(peer)?;
        validate(local)?;
        let cfg = config(home)?;
        {
            let svc = Client::create_onion_service(&cfg, service()?)?;
            let id = svc.onion_address().context("missing onion service key")?;
            ensure!(
                id.display_unredacted().to_string() == local,
                "onion identity differs from profile"
            );
        }
        let client = Client::create_bootstrapped(cfg).await?;
        let (svc, requests) = client
            .launch_onion_service(service()?)?
            .context("onion service disabled")?;
        let (tx, rx) = mpsc::channel(64);
        let streams = handle_rend_requests(requests);
        let listener = tokio::spawn(streams.for_each_concurrent(32, move |request| {
            let tx = tx.clone();
            async move {
                // A malformed or stalled stream must not stop other senders.
                let _ = timeout(DEADLINE, receive(request, tx)).await;
            }
        }));
        Ok(Self {
            client: client.isolated_client(),
            peer: peer.to_owned(),
            _service: svc,
            incoming: Mutex::new(Some(rx)),
            listener,
        })
    }
}

async fn receive(request: tor_hsservice::StreamRequest, tx: mpsc::Sender<Vec<u8>>) -> Result<()> {
    if !matches!(request.request(), IncomingStreamRequest::Begin(b) if b.port().get() == PORT) {
        return Ok(());
    }
    let mut stream = request.accept(Connected::new_empty()).await?;
    tx.send(read_frame(&mut stream).await?).await?;
    Ok(())
}

async fn read_frame(
    stream: &mut (impl futures::AsyncRead + Unpin),
) -> Result<Vec<u8>, TransportError> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let n = u32::from_be_bytes(header) as usize;
    if n > MAX_PACKET_LEN {
        return Err(TransportError::TooLarge(n));
    }
    let mut packet = vec![0; n];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

#[async_trait::async_trait]
impl Transport for TorTransport {
    fn name(&self) -> &'static str {
        "tor"
    }
    fn available(&self) -> bool {
        !self.listener.is_finished()
    }
    fn subscribe(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.incoming.lock().ok()?.take()
    }
    async fn send(&self, to: &PeerAddress, packet: &[u8]) -> Result<(), TransportError> {
        if !matches!(to, PeerAddress::Onion(addr) if addr == &self.peer) {
            return Err(TransportError::UnsupportedAddress);
        }
        if packet.len() > MAX_PACKET_LEN {
            return Err(TransportError::TooLarge(packet.len()));
        }
        timeout(DEADLINE, async {
            let mut stream = self
                .client
                .connect((self.peer.as_str(), PORT))
                .await
                .map_err(io::Error::other)?;
            stream
                .write_all(&(packet.len() as u32).to_be_bytes())
                .await?;
            stream.write_all(packet).await?;
            stream.flush().await?;
            Ok(())
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_only() {
        let onion = HsId::from([7; 32]).display_unredacted().to_string();
        validate(&onion).unwrap();
        for invalid in [
            "localhost",
            "127.0.0.1:7001",
            "example.com",
            "bad.onion",
            &format!("{onion}:7001"),
            &format!("sub.{onion}"),
        ] {
            assert!(validate(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn framing_checks_length_before_reading_body() {
        assert_eq!(
            read_frame(&mut &b"\0\0\0\x03abc"[..]).await.unwrap(),
            b"abc"
        );
        assert!(read_frame(&mut &b"\0\0\0\x03ab"[..]).await.is_err());
        assert!(matches!(
            read_frame(&mut &u32::MAX.to_be_bytes()[..]).await,
            Err(TransportError::TooLarge(_))
        ));
    }
}
