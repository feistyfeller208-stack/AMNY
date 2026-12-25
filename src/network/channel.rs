//! An authenticated, encrypted connection between two nodes.
//!
//! Every connection starts with a Noise XX handshake using the X25519 keys nodes
//! already have. Once it completes, each side has proven that it holds the secret
//! key behind the public key it showed. Everything after it is encrypted, so
//! somebody relaying the bytes can drop them but not read, change or add any.
//!
//! In a network with a join password, the handshake also proves that both sides know it
//! (Noise XXpsk3). It goes into the last message only. So whoever listens in, or connects
//! to a node, learns nothing they could test guesses against. Only a node that we connect
//! to ourselves could do that, which is why the password should not be a weak one.

use sodiumoxide::crypto::box_::SecretKey;
use snow::{Builder, HandshakeState, TransportState};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::time::Duration;

use crate::network::password::JoinPassword;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const NOISE_PATTERN_WITH_PASSWORD: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"amny-node-v2";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SEGMENT: usize = 65535; // Noise's limit for one message
const TAG_SIZE: usize = 16;
/// Sent instead of a handshake message, only so that the other side can say what is wrong.
const REFUSAL: &[u8] = b"amny: join password";

pub const NEEDS_PASSWORD: &str = "That network needs a join password";
pub const WRONG_PASSWORD: &str = "That network has a different join password";
pub const HAS_NO_PASSWORD: &str = "That node does not use a join password, so it is not in your network";

/// Whether a connection failed because the two sides are not in the same network.
pub fn is_password_problem(error: &str) -> bool {
    [NEEDS_PASSWORD, WRONG_PASSWORD, HAS_NO_PASSWORD].contains(&error)
}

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
    /// prove that key, and is told nothing about us if they cannot. With `password`, they
    /// must prove that they know it.
    pub fn connect(
        mut stream: impl Wire + 'static, secret: &SecretKey, expected: Option<&str>, password: Option<&JoinPassword>,
    ) -> Result<Channel, String> {
        let timeouts = begin_handshake(&mut stream);
        let mut hs = builder(secret, password)?.build_initiator().map_err(failed)?;
        send(&mut stream, &mut hs)?;
        let answer = read_segment(&mut stream).map_err(failed)?;
        if answer == REFUSAL {
            return Err(NEEDS_PASSWORD.to_string());
        }
        // A node without a password answers, but in a way that does not fit ours.
        read_message(&mut hs, &answer).map_err(|e| if password.is_some() { HAS_NO_PASSWORD.to_string() } else { e })?;
        let remote_key = proven_key(&hs)?;
        if expected.is_some_and(|k| !k.eq_ignore_ascii_case(&remote_key)) {
            return Err("A different node answered at this address".to_string());
        }
        send(&mut stream, &mut hs)?;
        let mut noise = hs.into_transport_mode().map_err(failed)?;
        if password.is_some() {
            // So far only we have proven that we know it.
            let proof = read_segment(&mut stream).map_err(failed)?;
            noise.read_message(&proof, &mut vec![0u8; proof.len()]).map_err(|_| WRONG_PASSWORD.to_string())?;
        }
        Ok(Channel::finish(stream, noise, remote_key, timeouts))
    }

    /// Opens a channel on a connection somebody made to us. With `password`, they must
    /// prove that they know it.
    pub fn accept(mut stream: impl Wire + 'static, secret: &SecretKey, password: Option<&JoinPassword>) -> Result<Channel, String> {
        let timeouts = begin_handshake(&mut stream);
        let mut hs = builder(secret, password)?.build_responder().map_err(failed)?;
        receive(&mut stream, &mut hs, password)?;
        send(&mut stream, &mut hs)?;
        receive(&mut stream, &mut hs, password)?;
        let remote_key = proven_key(&hs)?;
        let mut noise = hs.into_transport_mode().map_err(failed)?;
        if password.is_some() {
            let mut proof = [0u8; TAG_SIZE];
            noise.write_message(&[], &mut proof).map_err(failed)?;
            write_segment(&mut stream, &proof).and_then(|_| stream.flush()).map_err(failed)?;
        }
        Ok(Channel::finish(stream, noise, remote_key, timeouts))
    }

    /// The public key the other side proved it owns, in lowercase hex.
    pub fn remote_key(&self) -> &str {
        &self.remote_key
    }

    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.stream.remote_ip()
    }

    fn finish(mut stream: impl Wire + 'static, noise: TransportState, remote_key: String, timeouts: Timeouts) -> Channel {
        stream.set_timeouts(timeouts);
        Channel { stream: Box::new(stream), noise, remote_key, incoming: Vec::new(), read_pos: 0, outgoing: Vec::new() }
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

fn builder<'a>(secret: &'a SecretKey, password: Option<&'a JoinPassword>) -> Result<Builder<'a>, String> {
    let pattern = if password.is_some() { NOISE_PATTERN_WITH_PASSWORD } else { NOISE_PATTERN };
    let builder = Builder::new(pattern.parse().map_err(failed)?)
        .prologue(PROLOGUE)
        .and_then(|b| b.local_private_key(&secret.0))
        .map_err(failed)?;
    match password {
        Some(p) => builder.psk(3, p.key()).map_err(failed),
        None => Ok(builder),
    }
}

fn proven_key(hs: &HandshakeState) -> Result<String, String> {
    hs.get_remote_static().map(hex::encode).ok_or_else(|| failed(()))
}

fn send(stream: &mut impl Wire, hs: &mut HandshakeState) -> Result<(), String> {
    let mut buf = [0u8; 256];
    let n = hs.write_message(&[], &mut buf).map_err(failed)?;
    write_segment(stream, &buf[..n]).and_then(|_| stream.flush()).map_err(failed)
}

fn receive(stream: &mut impl Wire, hs: &mut HandshakeState, password: Option<&JoinPassword>) -> Result<(), String> {
    let message = read_segment(stream).map_err(failed)?;
    let read = read_message(hs, &message);
    if read.is_err() && password.is_some() {
        let _ = write_segment(stream, REFUSAL).and_then(|_| stream.flush());
    }
    read
}

fn read_message(hs: &mut HandshakeState, message: &[u8]) -> Result<(), String> {
    hs.read_message(message, &mut vec![0u8; message.len()]).map(|_| ()).map_err(failed)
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
