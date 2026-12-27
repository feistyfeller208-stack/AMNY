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
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::network::nodes::Origin;
use crate::network::password::JoinPassword;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const NOISE_PATTERN_WITH_PASSWORD: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"amny-node-v2";
/// For all of it together, however slowly the other side sends.
const HANDSHAKE_TIME: Duration = Duration::from_secs(10);
const MAX_SEGMENT: usize = 65535; // Noise's limit for one message
const TAG_SIZE: usize = 16;
/// Sent instead of a handshake message, only so that the other side can say what is wrong.
const REFUSAL: &[u8] = b"amny: join password";
/// Sent ahead of the handshake by a node that passes the connection along for another one.
const PASSED_ALONG: &[u8] = b"amny: passed along";

pub const NEEDS_PASSWORD: &str = "That network needs a join password";
pub const WRONG_PASSWORD: &str = "That network has a different join password";
pub const HAS_NO_PASSWORD: &str = "That node does not use a join password, so it is not in your network";

/// Whether a connection failed because the two sides are not in the same network.
pub fn is_password_problem(error: &str) -> bool {
    [NEEDS_PASSWORD, WRONG_PASSWORD, HAS_NO_PASSWORD].contains(&error)
}

/// Read and write timeouts.
pub type Timeouts = (Option<Duration>, Option<Duration>);

/// Ends a connection, also while other threads are reading from it or writing to it.
pub type Stop = Arc<dyn Fn() + Send + Sync>;

/// The sending half of a connection.
pub trait WriteEnd: Write + Send {
    /// Lets the other side know that nothing more will come.
    fn close(&mut self);
}

/// Both halves of a connection, for use at the same time.
pub type Ends = (Box<dyn Read + Send>, Box<dyn WriteEnd>);

/// What a channel can run over: a TCP connection, a libp2p stream, or a channel to a node
/// that passes everything along.
pub trait Wire: Read + Write + Send {
    fn timeouts(&self) -> Timeouts;
    fn set_timeouts(&mut self, timeouts: Timeouts);
    fn origin(&self) -> Origin;
    fn stopper(&self) -> Stop;
    fn split(self: Box<Self>) -> io::Result<Ends>;
}

impl Wire for TcpStream {
    fn timeouts(&self) -> Timeouts {
        (self.read_timeout().ok().flatten(), self.write_timeout().ok().flatten())
    }
    fn set_timeouts(&mut self, timeouts: Timeouts) {
        self.set_read_timeout(timeouts.0).ok();
        self.set_write_timeout(timeouts.1).ok();
    }
    fn origin(&self) -> Origin { Origin { ip: self.peer_addr().ok().map(|a| a.ip()), relayed: None } }
    fn stopper(&self) -> Stop {
        let stream = self.try_clone();
        Arc::new(move || if let Ok(stream) = &stream { stream.shutdown(Shutdown::Both).ok(); })
    }
    fn split(self: Box<Self>) -> io::Result<Ends> { Ok((Box::new(self.try_clone()?), self)) }
}

impl WriteEnd for TcpStream {
    fn close(&mut self) { self.shutdown(Shutdown::Write).ok(); }
}

pub struct Channel {
    stream: Box<dyn Wire>,
    noise: TransportState,
    remote_key: String,
    passed_along: bool,
    incoming: Incoming,
    outgoing: Vec<u8>,
}

/// Tells the node at the other end that this connection is somebody else's. It then does not
/// pass it along once more. Otherwise one connection could go round and round between nodes
/// until none of them had room for anybody else.
pub fn mark_passed_along(stream: &mut (impl Write + ?Sized)) -> Result<(), String> {
    write_segment(stream, PASSED_ALONG).and_then(|_| stream.flush()).map_err(failed)
}

impl Channel {
    /// Opens a channel on a connection we made. With `expected`, whoever answers must
    /// prove that key, and is told nothing about us if they cannot. With `password`, they
    /// must prove that they know it.
    pub fn connect(
        mut stream: impl Wire + 'static, secret: &SecretKey, expected: Option<&str>, password: Option<&JoinPassword>,
    ) -> Result<Channel, String> {
        let timeouts = stream.timeouts();
        let mut limited = Limited::new(&mut stream);
        let mut hs = builder(secret, password)?.build_initiator().map_err(failed)?;
        send(&mut limited, &mut hs)?;
        let answer = read_segment(&mut limited).map_err(failed)?;
        if answer == REFUSAL {
            return Err(NEEDS_PASSWORD.to_string());
        }
        // A node without a password answers, but in a way that does not fit ours.
        read_message(&mut hs, &answer).map_err(|e| if password.is_some() { HAS_NO_PASSWORD.to_string() } else { e })?;
        let remote_key = proven_key(&hs)?;
        if expected.is_some_and(|k| !k.eq_ignore_ascii_case(&remote_key)) {
            return Err("A different node answered at this address".to_string());
        }
        send(&mut limited, &mut hs)?;
        let mut noise = hs.into_transport_mode().map_err(failed)?;
        if password.is_some() {
            // So far only we have proven that we know it.
            let proof = read_segment(&mut limited).map_err(failed)?;
            noise.read_message(&proof, &mut vec![0u8; proof.len()]).map_err(|_| WRONG_PASSWORD.to_string())?;
        }
        Ok(Channel::finish(stream, noise, remote_key, timeouts, false))
    }

    /// Opens a channel on a connection somebody made to us. With `password`, they must
    /// prove that they know it.
    pub fn accept(mut stream: impl Wire + 'static, secret: &SecretKey, password: Option<&JoinPassword>) -> Result<Channel, String> {
        let timeouts = stream.timeouts();
        let mut limited = Limited::new(&mut stream);
        let mut hs = builder(secret, password)?.build_responder().map_err(failed)?;
        let mut first = read_segment(&mut limited).map_err(failed)?;
        let passed_along = first == PASSED_ALONG;
        if passed_along { first = read_segment(&mut limited).map_err(failed)?; }
        understand(&mut limited, &mut hs, &first, password)?;
        send(&mut limited, &mut hs)?;
        let second = read_segment(&mut limited).map_err(failed)?;
        understand(&mut limited, &mut hs, &second, password)?;
        let remote_key = proven_key(&hs)?;
        let mut noise = hs.into_transport_mode().map_err(failed)?;
        if password.is_some() {
            let mut proof = [0u8; TAG_SIZE];
            noise.write_message(&[], &mut proof).map_err(failed)?;
            write_segment(&mut limited, &proof).and_then(|_| limited.flush()).map_err(failed)?;
        }
        Ok(Channel::finish(stream, noise, remote_key, timeouts, passed_along))
    }

    /// The public key the other side proved it owns, in lowercase hex.
    pub fn remote_key(&self) -> &str {
        &self.remote_key
    }

    /// Where the other side really is, or the relay in between.
    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.stream.origin().ip
    }

    /// Whether the node that connected to us did so for somebody else.
    pub fn passed_along(&self) -> bool {
        self.passed_along
    }

    fn finish(mut stream: impl Wire + 'static, noise: TransportState, remote_key: String, timeouts: Timeouts, passed_along: bool) -> Channel {
        stream.set_timeouts(timeouts);
        Channel { stream: Box::new(stream), noise, remote_key, passed_along, incoming: Incoming::default(), outgoing: Vec::new() }
    }
}

impl Write for Channel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_sealed(&mut *self.stream, &mut self.outgoing, buf, |data, out| self.noise.write_message(data, out))
    }

    fn flush(&mut self) -> io::Result<()> {
        flush_sealed(&mut *self.stream, &mut self.outgoing, |data, out| self.noise.write_message(data, out))
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.incoming.read(&mut *self.stream, buf, |data, out| self.noise.read_message(data, out))
    }
}

impl Wire for Channel {
    fn timeouts(&self) -> Timeouts { self.stream.timeouts() }
    fn set_timeouts(&mut self, timeouts: Timeouts) { self.stream.set_timeouts(timeouts); }
    fn origin(&self) -> Origin { self.stream.origin() }
    fn stopper(&self) -> Stop { self.stream.stopper() }
    fn split(self: Box<Self>) -> io::Result<Ends> {
        let (reader, writer) = self.stream.split()?;
        let noise = Arc::new(Mutex::new(self.noise));
        Ok((
            Box::new(ChannelReader { stream: reader, noise: Arc::clone(&noise), incoming: self.incoming }),
            Box::new(ChannelWriter { stream: writer, noise, outgoing: self.outgoing }),
        ))
    }
}

struct ChannelReader {
    stream: Box<dyn Read + Send>,
    noise: Arc<Mutex<TransportState>>,
    incoming: Incoming,
}

struct ChannelWriter {
    stream: Box<dyn WriteEnd>,
    noise: Arc<Mutex<TransportState>>,
    outgoing: Vec<u8>,
}

// The lock is only held to encrypt or decrypt, never while waiting for the other side.
impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.incoming.read(&mut *self.stream, buf, |data, out| self.noise.lock().unwrap().read_message(data, out))
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_sealed(&mut *self.stream, &mut self.outgoing, buf, |data, out| self.noise.lock().unwrap().write_message(data, out))
    }

    fn flush(&mut self) -> io::Result<()> {
        flush_sealed(&mut *self.stream, &mut self.outgoing, |data, out| self.noise.lock().unwrap().write_message(data, out))
    }
}

impl WriteEnd for ChannelWriter {
    fn close(&mut self) { self.stream.close(); }
}

/// What has been decrypted but not read yet.
#[derive(Default)]
struct Incoming {
    data: Vec<u8>,
    pos: usize,
}

impl Incoming {
    fn read(
        &mut self, stream: &mut (impl Read + ?Sized), buf: &mut [u8],
        open: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, snow::Error>,
    ) -> io::Result<usize> {
        if self.pos == self.data.len() {
            let sealed = read_segment(stream)?;
            self.data.resize(sealed.len(), 0);
            let n = open(&sealed, &mut self.data).map_err(io::Error::other)?;
            self.data.truncate(n);
            self.pos = 0;
        }
        let n = buf.len().min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn write_sealed(
    stream: &mut (impl Write + ?Sized), outgoing: &mut Vec<u8>, buf: &[u8],
    seal: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, snow::Error>,
) -> io::Result<usize> {
    let limit = MAX_SEGMENT - TAG_SIZE;
    let n = buf.len().min(limit - outgoing.len());
    outgoing.extend_from_slice(&buf[..n]);
    if outgoing.len() == limit {
        send_segment(stream, outgoing, seal)?;
    }
    Ok(n)
}

fn flush_sealed(
    stream: &mut (impl Write + ?Sized), outgoing: &mut Vec<u8>,
    seal: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, snow::Error>,
) -> io::Result<()> {
    if !outgoing.is_empty() {
        send_segment(stream, outgoing, seal)?;
    }
    stream.flush()
}

fn send_segment(
    stream: &mut (impl Write + ?Sized), outgoing: &mut Vec<u8>,
    seal: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, snow::Error>,
) -> io::Result<()> {
    let mut sealed = vec![0u8; outgoing.len() + TAG_SIZE];
    let n = seal(outgoing, &mut sealed).map_err(io::Error::other)?;
    outgoing.clear();
    write_segment(stream, &sealed[..n])
}

/// A connection for as long as the handshake may take. A timeout alone starts again with
/// every byte, so somebody who sends very slowly could stay for ever.
struct Limited<'a, W> {
    stream: &'a mut W,
    until: Instant,
}

impl<'a, W: Wire> Limited<'a, W> {
    fn new(stream: &'a mut W) -> Self {
        Limited { stream, until: Instant::now() + HANDSHAKE_TIME }
    }

    fn time_left(&mut self) -> io::Result<&mut W> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
        self.stream.set_timeouts((Some(left), Some(left)));
        Ok(self.stream)
    }
}

impl<W: Wire> Read for Limited<'_, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { self.time_left()?.read(buf) }
}

impl<W: Wire> Write for Limited<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { self.time_left()?.write(buf) }
    fn flush(&mut self) -> io::Result<()> { self.time_left()?.flush() }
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

fn send(stream: &mut impl Write, hs: &mut HandshakeState) -> Result<(), String> {
    let mut buf = [0u8; 256];
    let n = hs.write_message(&[], &mut buf).map_err(failed)?;
    write_segment(stream, &buf[..n]).and_then(|_| stream.flush()).map_err(failed)
}

fn understand(stream: &mut impl Write, hs: &mut HandshakeState, message: &[u8], password: Option<&JoinPassword>) -> Result<(), String> {
    let read = read_message(hs, message);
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
