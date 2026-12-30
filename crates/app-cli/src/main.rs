#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use app_crypto::{LocalKeys, PublicIdentity, Session, safety_number};
use app_proto::{APP_DIR_NAME, APP_NAME, PreKeyBundle, WirePacket};
use app_transport::{PeerAddress, Priority, TcpTransport, TransportError, TransportManager};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, BufReader};
use zeroize::Zeroizing;

const KEYS_FILE: &str = "keys.bin";
const BUNDLE_FILE: &str = "bundle.bin";
const CONTACTS_DIR: &str = "contacts";

#[derive(Parser)]
#[command(name = APP_NAME, about = "End-to-end encrypted messenger (Tor onion services)")]
struct Cli {
    /// Data directory (default: $XDG_DATA_HOME/<app> or ~/.local/share/<app>).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new identity, and a first bundle file.
    Init {
        /// Use development TCP instead of Tor (loopback IP:port only).
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
    },
    /// Show identity keys and write a fresh bundle file. Run once per contact:
    /// each bundle carries its own one-time prekeys.
    ShowId {
        /// One-time prekeys in the new bundle.
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(0..=100))]
        prekeys: u32,
    },
    /// Import a contact's bundle file.
    AddContact {
        bundle_file: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Chat with a contact. Type lines; Ctrl-D to quit.
    Chat { contact: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let home = match cli.home {
        Some(h) => h,
        None => default_home()?,
    };
    match cli.cmd {
        Cmd::Init { listen } => init(&home, listen),
        Cmd::ShowId { prekeys } => show_id(&home, prekeys),
        Cmd::AddContact { bundle_file, name } => add_contact(&home, &bundle_file, &name),
        Cmd::Chat { contact } => chat(&home, &contact).await,
    }
}

fn default_home() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_DATA_HOME") {
        Some(d) => PathBuf::from(d),
        None => {
            PathBuf::from(std::env::var_os("HOME").context("HOME not set")?).join(".local/share")
        }
    };
    Ok(base.join(APP_DIR_NAME))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Write a file readable only by us, atomically (temp file + rename).
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// shortcut: keys are stored unencrypted (0600 file), Phase 3 moves them into the Argon2id-encrypted store.
fn load_keys(home: &Path) -> Result<LocalKeys> {
    let bytes = Zeroizing::new(
        fs::read(home.join(KEYS_FILE)).context("no identity found; run `init` first")?,
    );
    Ok(LocalKeys::from_bytes(&bytes)?)
}

fn save_keys(home: &Path, keys: &LocalKeys) -> Result<()> {
    write_private(&home.join(KEYS_FILE), &keys.to_bytes())
}

/// Contact names become file names, so allow only a safe character set.
fn contact_path(home: &Path, name: &str) -> Result<PathBuf> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("contact name must be 1-64 chars of [A-Za-z0-9_-]");
    }
    Ok(home.join(CONTACTS_DIR).join(format!("{name}.bundle")))
}

fn identity_of(b: &PreKeyBundle) -> PublicIdentity {
    PublicIdentity {
        ed: b.identity_ed,
        x: b.identity_x,
    }
}

fn init(home: &Path, listen: Option<std::net::SocketAddr>) -> Result<()> {
    if home.join(KEYS_FILE).exists() {
        bail!("identity already exists in {}", home.display());
    }
    if listen.is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0) {
        bail!("development TCP requires a loopback IP and nonzero port");
    }
    fs::create_dir_all(home.join(CONTACTS_DIR))?;
    #[cfg(unix)]
    fs::set_permissions(home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let address = match listen {
        Some(addr) => addr.to_string(),
        None => app_tor::init_address(home)?,
    };
    let keys = LocalKeys::generate(&address, 0)?;
    save_keys(home, &keys)?;
    println!("Created identity in {}", home.display());
    show_id(home, 100)
}

fn show_id(home: &Path, prekeys: u32) -> Result<()> {
    let mut keys = load_keys(home)?;
    let id = keys.public_identity();
    let bundle = keys.new_bundle(prekeys)?;
    save_keys(home, &keys)?; // before exporting, so no prekey leaves without its private half saved
    let bundle_path = home.join(BUNDLE_FILE);
    fs::write(&bundle_path, bundle.encode()?)?;
    println!("Signing key (Ed25519): {}", hex(&id.ed));
    println!("DH key (X25519):       {}", hex(&id.x));
    println!("Address:               {}", keys.address());
    println!("Bundle file:           {}", bundle_path.display());
    println!("Give the bundle file to ONE contact out of band; run show-id again for the next.");
    Ok(())
}

fn destination(local: &str, remote: &str) -> Result<PeerAddress> {
    if let Ok(bind) = local.parse::<std::net::SocketAddr>() {
        let peer = remote
            .parse::<std::net::SocketAddr>()
            .context("TCP profiles require TCP contacts")?;
        if !bind.ip().is_loopback() || !peer.ip().is_loopback() || peer.port() == 0 {
            bail!("development TCP is limited to loopback");
        }
        Ok(PeerAddress::Tcp(peer))
    } else {
        app_tor::validate(local)?;
        app_tor::validate(remote)?;
        Ok(PeerAddress::Onion(remote.to_owned()))
    }
}

fn add_contact(home: &Path, file: &Path, name: &str) -> Result<()> {
    let keys = load_keys(home)?;
    let bundle = PreKeyBundle::decode(&fs::read(file)?).context("not a valid bundle file")?;
    app_crypto::verify_bundle(&bundle).context("bundle signature check failed")?;
    destination(keys.address(), &bundle.address)?;
    let path = contact_path(home, name)?;
    write_private(&path, &bundle.encode()?)?;
    println!("Added {name} at {}", bundle.address);
    print_safety_number(&keys.public_identity(), &identity_of(&bundle));
    Ok(())
}

fn print_safety_number(me: &PublicIdentity, them: &PublicIdentity) {
    let n = safety_number(me, them);
    let groups: Vec<_> = n
        .as_bytes()
        .chunks(5)
        .map(|c| String::from_utf8_lossy(c))
        .collect();
    println!("Safety number (compare with your contact in person):");
    println!("  {}", groups.join(" "));
}

/// Show a peer's text, without control characters (no terminal escape injection).
fn show(name: &str, pt: &[u8]) {
    if pt.is_empty() {
        println!("[secure session with {name} established]");
    } else {
        let text: String = String::from_utf8_lossy(pt)
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        println!("{name}> {text}");
    }
}

async fn send_hello(
    transport: &TransportManager,
    incoming: &tokio::sync::mpsc::Receiver<Vec<u8>>,
    hello: &[u8],
    name: &str,
) -> Result<()> {
    let mut waiting = false;
    while !incoming.is_closed() {
        let e = match transport.send(hello).await {
            Ok(()) => return Ok(()),
            Err(TransportError::Io(e)) => e,
            Err(e) => return Err(e.into()),
        };
        if !waiting {
            println!("waiting for {name} to come online ({e})...");
            waiting = true;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("transport stopped")
}

async fn chat(home: &Path, name: &str) -> Result<()> {
    let mut keys = load_keys(home)?;
    let contact_file = contact_path(home, name)?;
    let mut bundle = PreKeyBundle::decode(
        &fs::read(&contact_file).with_context(|| format!("unknown contact {name}"))?,
    )?;
    let them = identity_of(&bundle);
    let me = keys.public_identity();
    app_crypto::verify_bundle(&bundle)?;
    let peer = destination(keys.address(), &bundle.address)?;
    let mut transport = TransportManager::default();
    match &peer {
        PeerAddress::Tcp(_) => {
            let tcp = TcpTransport::bind(keys.address().parse()?).await?;
            transport.register(Priority::DevTcp, Box::new(tcp), peer)?;
        }
        PeerAddress::Onion(addr) => {
            println!("Bootstrapping Tor and launching onion service...");
            let tor = app_tor::TorTransport::launch(home, keys.address(), addr).await?;
            transport.register(Priority::Tor, Box::new(tor), peer)?;
            println!("Tor connected. Onion service publication can take several minutes.");
        }
    }
    let mut incoming = transport
        .subscribe()
        .context("transport already subscribed")?;

    print_safety_number(&me, &them);

    // shortcut: sessions live in memory for one `chat` run, so every run starts a new X3DH; Phase 3 persists them.
    // The side with the smaller DH key starts the session, so both never start at once.
    let mut session = None;
    if me.x < them.x {
        let mut s = Session::initiate(&keys, &bundle)?;
        if let Some(id) = s.used_one_time_prekey() {
            bundle.one_time_prekeys.retain(|k| k.id != id);
            write_private(&contact_file, &bundle.encode()?)?;
        }
        let hello = s.encrypt(b"")?.encode()?;
        send_hello(&transport, &incoming, &hello, name).await?;
        session = Some(s);
    } else {
        println!("waiting for {name} to start the session...");
    }

    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            line = stdin.next_line() => {
                let Some(line) = line? else { break };
                let Some(s) = session.as_mut() else {
                    println!("(no session yet: waiting for {name})");
                    continue;
                };
                let packet = s.encrypt(line.as_bytes())?.encode()?;
                if let Err(e) = transport.send(&packet).await {
                    eprintln!("send failed: {e}");
                }
            }
            frame = incoming.recv() => {
                let frame=frame.context("transport stopped")?;
                // Fail closed: anything that does not parse and authenticate is dropped.
                match WirePacket::decode(&frame) {
                    Err(e) => eprintln!("dropped packet: {e}"),
                    Ok(WirePacket::Message(m)) => match session.as_mut().map(|s| s.decrypt(&m)) {
                        Some(Ok(pt)) => show(name, &pt),
                        Some(Err(e)) => eprintln!("dropped message: {e}"),
                        None => eprintln!("dropped message: no session (ask {name} to restart chat)"),
                    },
                    Ok(WirePacket::PreKey(m)) => {
                        // Either a repeat for our current session, or a new session.
                        if let Some(Ok(pt)) = session.as_mut().map(|s| s.decrypt(&m.message)) {
                            show(name, &pt);
                            continue;
                        }
                        match Session::respond(&mut keys, &m, &them) {
                            Ok((s, pt)) => {
                                save_keys(home, &keys)?; // the used one-time prekey is gone
                                session = Some(s);
                                show(name, &pt);
                            }
                            Err(e) => eprintln!("dropped session start: {e}"),
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn handshake_stops_on_permanent_error_or_closed_listener() {
    let (tx, incoming) = tokio::sync::mpsc::channel(1);
    let manager = TransportManager::default();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        send_hello(&manager, &incoming, b"hello", "peer"),
    )
    .await
    .unwrap();
    assert!(matches!(
        result.unwrap_err().downcast_ref::<TransportError>(),
        Some(TransportError::UnsupportedAddress)
    ));
    drop(tx);
    let error = send_hello(&manager, &incoming, b"hello", "peer")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "transport stopped");
}
