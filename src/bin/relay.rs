//! Lets AMNY nodes behind home routers find each other. Run it on a machine with a
//! public IP address: cargo run --release --bin relay -- <public ip> [port]

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use amny::network::p2p::{local_ip, start_relay, RELAY_BYTES_PER_CONNECTION};
use libp2p::identity::Keypair;

const DEFAULT_PORT: u16 = 4001;

/// The relay's address contains its identity, so it has to stay the same.
fn load_or_create_identity(path: &Path) -> Result<Keypair, String> {
    if let Ok(bytes) = fs::read(path) {
        return Keypair::from_protobuf_encoding(&bytes).map_err(|_| format!("{} is damaged", path.display()));
    }
    let keys = Keypair::generate_ed25519();
    let bytes = keys.to_protobuf_encoding().map_err(|e| e.to_string())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|e| format!("Cannot save {}: {}", path.display(), e))?;
    Ok(keys)
}

fn public_ip(arg: Option<String>) -> Result<Ipv4Addr, String> {
    if let Some(ip) = arg {
        return ip.parse().map_err(|_| format!("'{}' is not an IPv4 address, like 203.0.113.10", ip));
    }
    match local_ip() {
        Some(IpAddr::V4(ip)) if !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() => Ok(ip),
        _ => Err("This machine does not know its public IP address.\nUsage: relay <public ip> [port]".to_string()),
    }
}

fn run() -> Result<(), String> {
    let ip = public_ip(std::env::args().nth(1))?;
    let port = match std::env::args().nth(2) {
        Some(p) => p.parse().map_err(|_| "Port must be a number".to_string())?,
        None => DEFAULT_PORT,
    };
    fs::create_dir_all("amny_data").map_err(|e| format!("Cannot create amny_data: {}", e))?;
    let keys = load_or_create_identity(Path::new("amny_data/relay.key"))?;
    let address = start_relay(keys, ip.into(), port, RELAY_BYTES_PER_CONNECTION)?;

    println!("AMNY relay running. TCP port {} must be open to the internet.\n", port);
    println!("On every node, type:\n  relay {}\n", address);
    println!("Anyone with this address can use the relay. Press Ctrl+C to stop.");
    loop { std::thread::park(); }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
