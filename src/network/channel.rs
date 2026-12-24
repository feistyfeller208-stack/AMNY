//! An authenticated, encrypted connection between two nodes.
//!
//! Every connection starts with a Noise XX handshake using the X25519 keys nodes
//! already have. Once it completes, each side has proven that it holds the secret
//! key behind the public key it showed. Everything after it is encrypted, so
//! somebody relaying the bytes can drop them but not read, change or add any.

use sodiumoxide::crypto::box_::SecretKey;
use snow::{Builder, HandshakeState, TransportState};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"amny-node-v2";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SEGMENT: usize = 65535; // Noise's limit for one message
const TAG_SIZE: usize = 16;

/// Read and write timeouts.
pub type Timeouts = (Option<Duration>, Option<Duration>);

/// What a channel can run over: a TCP connection or a libp2p stream.
pub trait Wire: Read + Write + Send {
    fn timeouts(&self) -> Timeouts;
    fn set_timeouts(&mut self, timeouts: Timeouts);
    /// Where the other side really is, or the relay in between.
    fn remote_ip(&self) -> Option<IpAddr>;
}

impl Wire for TcpStream {
    fn timeouts(&self) -> Timeouts {
        (self.read_timeout().ok().flatten(), self.write_timeout().ok().flatten())
    }
    fn set_timeouts(&mut self, timeouts: Timeouts) {
        self.set_read_timeout(timeouts.0).ok();
        self.set_write_timeout(timeouts.1).ok();
    }
    fn remote_ip(&self) -> Option<IpAddr> { self.peer_addr().ok().map(|a| a.ip()) }
}

pub struct Channel {
    stream: Box<dyn Wire>,
    noise: TransportState,
    remote_key: String,
    incoming: Vec<u8>,
    read_pos: usize,
    outgoing: Vec<u8>,
}

impl Channel {
    /// Opens a channel on a connection we made. With `expected`, whoever answers must
    /// prove that key, and is told nothing about us if they cannot.
    pub fn connect(mut stream: impl Wire + 'static, secret: &SecretKey, expected: Option<&str>) -> Result<Channel, String> {
        let timeouts = begin_handshake(&mut stream);
        let mut hs = builder(secret)?.build_initiator().map_err(failed)?;
        send(&mut stream, &mut hs)?;
        receive(&mut stream, &mut hs)?;
        let remote_key = proven_key(&hs)?;
        if expected.is_some_and(|k| !k.eq_ignore_ascii_case(&remote_key)) {
            return Err("A different node answered at this address".to_string());
        }
        send(&mut stream, &mut hs)?;
        Channel::finish(stream, hs, remote_key, timeouts)
    }

    /// Opens a channel on a connection somebody made to us.
    pub fn accept(mut stream: impl Wire + 'static, secret: &SecretKey) -> Result<Channel, String> {
        let timeouts = begin_handshake(&mut stream);
        let mut hs = builder(secret)?.build_responder().map_err(failed)?;
        receive(&mut stream, &mut hs)?;
        send(&mut stream, &mut hs)?;
        receive(&mut stream, &mut hs)?;
        let remote_key = proven_key(&hs)?;
        Channel::finish(stream, hs, remote_key, timeouts)
    }

    /// The public key the other side proved it owns, in lowercase hex.
    pub fn remote_key(&self) -> &str {
        &self.remote_key
    }

    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.stream.remote_ip()
    }

    fn finish(mut stream: impl Wire + 'static, hs: HandshakeState, remote_key: String, timeouts: Timeouts) -> Result<Channel, String> {
        stream.set_timeouts(timeouts);
        let noise = hs.into_transport_mode().map_err(failed)?;
        Ok(Channel { stream: Box::new(stream), noise, remote_key, incoming: Vec::new(), read_pos: 0, outgoing: Vec::new() })
    }

    fn send_segment(&mut self) -> io::Result<()> {
        let mut sealed = vec![0u8; self.outgoing.len() + TAG_SIZE];
        let n = self.noise.write_message(&self.outgoing, &mut sealed).map_err(io::Error::other)?;
        self.outgoing.clear();
        write_segment(&mut *self.stream, &sealed[..n])
    }
}

impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let limit = MAX_SEGMENT - TAG_SIZE;
        let n = buf.len().min(limit - self.outgoing.len());
        self.outgoing.extend_from_slice(&buf[..n]);
        if self.outgoing.len() == limit {
            self.send_segment()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.outgoing.is_empty() {
            self.send_segment()?;
        }
        self.stream.flush()
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read_pos == self.incoming.len() {
            let sealed = read_segment(&mut *self.stream)?;
            self.incoming.resize(sealed.len(), 0);
            let n = self.noise.read_message(&sealed, &mut self.incoming).map_err(io::Error::other)?;
            self.incoming.truncate(n);
            self.read_pos = 0;
        }
        let n = buf.len().min(self.incoming.len() - self.read_pos);
        buf[..n].copy_from_slice(&self.incoming[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        Ok(n)
    }
}

/// Shortens the timeouts for the handshake and returns the ones to restore afterwards.
fn begin_handshake(stream: &mut impl Wire) -> Timeouts {
    let before = stream.timeouts();
    stream.set_timeouts((Some(HANDSHAKE_TIMEOUT), Some(HANDSHAKE_TIMEOUT)));
    before
}

fn failed<E>(_: E) -> String {
    "Handshake failed. The other side may not be an AMNY node, or runs an older version".to_string()
}

fn builder(secret: &SecretKey) -> Result<Builder<'_>, String> {
    let params = NOISE_PATTERN.parse().map_err(failed)?;
    Builder::new(params)
        .prologue(PROLOGUE)
        .and_then(|b| b.local_private_key(&secret.0))
        .map_err(failed)
}

fn proven_key(hs: &HandshakeState) -> Result<String, String> {
    hs.get_remote_static().map(hex::encode).ok_or_else(|| failed(()))
}

fn send(stream: &mut impl Wire, hs: &mut HandshakeState) -> Result<(), String> {
    let mut buf = [0u8; 256];
    let n = hs.write_message(&[], &mut buf).map_err(failed)?;
    write_segment(stream, &buf[..n]).and_then(|_| stream.flush()).map_err(failed)
}

fn receive(stream: &mut impl Wire, hs: &mut HandshakeState) -> Result<(), String> {
    let message = read_segment(stream).map_err(failed)?;
    hs.read_message(&message, &mut vec![0u8; message.len()]).map_err(failed)?;
    Ok(())
}

fn write_segment(stream: &mut (impl Write + ?Sized), data: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out)
}

fn read_segment(stream: &mut (impl Read + ?Sized)) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut data = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut data)?;
    Ok(data)
}
