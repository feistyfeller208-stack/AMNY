//! Reaching nodes through libp2p, so that nodes behind home routers can connect.
//!
//! A node keeps a reservation on a relay, which passes the first bytes between two
//! nodes. They then try to open a direct connection through both routers (hole
//! punching) and stop using the relay if that works.
//!
//! libp2p only moves bytes here. Who a node is, is decided by the [`Channel`] that runs
//! on top, exactly as on a plain TCP connection.
//!
//! libp2p is asynchronous and the rest of AMNY is not, so it runs on its own threads and
//! hands out ordinary blocking streams. Nothing here may be called from those threads.
//!
//! [`Channel`]: crate::network::channel::Channel

use futures::StreamExt;
use libp2p::core::transport::ListenerId;
use libp2p::core::ConnectedPoint;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{dcutr, identify, noise, relay, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::box_::SecretKey;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::num::NonZeroU32;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;

use crate::network::channel::{Ends, Stop, Timeouts, Wire, WriteEnd};
use crate::network::nodes::Origin;

const PROTOCOL: StreamProtocol = StreamProtocol::new("/amny/2");
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a new relayed connection waits for hole punching before it is used as it is.
const HOLE_PUNCH_TIME: Duration = Duration::from_secs(4);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const RELAY_RETRY: Duration = Duration::from_secs(10);

const MAX_ADDRESSES: usize = 3;
const MAX_ADDRESS_LEN: usize = 256;

/// What one connection through our relay may carry. When it is used up, nodes reconnect.
pub const RELAY_BYTES_PER_CONNECTION: u64 = 4 * 1024 * 1024 * 1024;

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("amny-p2p")
            .enable_all()
            .build()
            .expect("Failed to start the network threads")
    })
}

/// The address other machines on this network can use, if there is a network.
pub fn local_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?; // sends nothing, only picks a route
    Some(sock.local_addr().ok()?.ip())
}

/// The node's lasting libp2p identity. It follows from the node's key, so there is no
/// second secret to store, and it reveals nothing about that key.
fn lasting_identity(secret: &SecretKey) -> Keypair {
    let mut seed = Sha256::new();
    seed.update(b"amny-p2p-v1");
    seed.update(secret.0);
    Keypair::ed25519_from_bytes(seed.finalize().to_vec()).expect("a seed is 32 bytes")
}

fn target(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(id)) => Some(id),
        _ => None,
    }
}

/// Keeps the addresses that can be used, all of which must lead to the same peer.
pub fn valid_addresses(addresses: Vec<String>) -> Vec<String> {
    let mut peer = None;
    addresses
        .into_iter()
        .take(MAX_ADDRESSES)
        .filter(|a| a.len() <= MAX_ADDRESS_LEN)
        .filter(|a| match a.parse::<Multiaddr>().ok().and_then(|m| target(&m)) {
            Some(id) => *peer.get_or_insert(id) == id,
            None => false,
        })
        .collect()
}

/// The machine that is connected to first for this address.
pub fn first_ip(address: &str) -> Option<IpAddr> {
    match address.parse::<Multiaddr>().ok()?.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(ip.into()),
        _ => None,
    }
}

/// Checks a relay's address: `/ip4/<ip>/tcp/<port>/p2p/<id>`, as printed by the relay.
pub fn parse_relay(address: &str) -> Result<Multiaddr, String> {
    let bad = || "That is not a relay address. Paste the whole line the relay printed, starting with /ip4/".to_string();
    let parsed: Multiaddr = address.trim().parse().map_err(|_| bad())?;
    let parts: Vec<Protocol> = parsed.iter().collect();
    match parts[..] {
        [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(port), Protocol::P2p(_)] if port != 0 => Ok(parsed),
        _ => Err(bad()),
    }
}

/// A libp2p stream that reads and writes like a TCP connection.
pub struct P2pStream {
    peer: PeerId,
    origin: Origin,
    inner: Compat<libp2p::Stream>,
    timeouts: Timeouts,
    stop: CancellationToken,
}

impl P2pStream {
    fn new(peer: PeerId, link: Option<Link>, stream: libp2p::Stream) -> Self {
        let limit = Some(Duration::from_secs(60));
        let direct = matches!(link, Some(Link::Direct(_)));
        let origin = Origin { ip: link.and_then(Link::ip), relayed: (!direct).then(|| peer.to_string()) };
        P2pStream { peer, origin, inner: stream.compat(), timeouts: (limit, limit), stop: CancellationToken::new() }
    }

    /// The other side's libp2p identity, which says nothing about which node it is.
    pub fn peer(&self) -> PeerId {
        self.peer
    }
}

fn wait<T>(stop: &CancellationToken, limit: Option<Duration>, work: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
    let limited = async {
        match limit {
            Some(d) => timeout(d, work).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
            None => work.await,
        }
    };
    runtime().block_on(async {
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            done = limited => done,
        }
    })
}

impl Read for P2pStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        wait(&self.stop, self.timeouts.0, self.inner.read(buf))
    }
}

impl Write for P2pStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        wait(&self.stop, self.timeouts.1, self.inner.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        wait(&self.stop, self.timeouts.1, self.inner.flush())
    }
}

impl Wire for P2pStream {
    fn timeouts(&self) -> Timeouts { self.timeouts }
    fn set_timeouts(&mut self, timeouts: Timeouts) { self.timeouts = timeouts; }
    fn origin(&self) -> Origin { self.origin.clone() }
    fn stopper(&self) -> Stop {
        let stop = self.stop.clone();
        std::sync::Arc::new(move || stop.cancel())
    }
    fn split(self: Box<Self>) -> io::Result<Ends> {
        let (reader, writer) = tokio::io::split(self.inner);
        Ok((
            Box::new(Half { inner: reader, limit: self.timeouts.0, stop: self.stop.clone() }),
            Box::new(Half { inner: writer, limit: self.timeouts.1, stop: self.stop }),
        ))
    }
}

struct Half<T> {
    inner: T,
    limit: Option<Duration>,
    stop: CancellationToken,
}

impl<T: AsyncRead + Unpin> Read for Half<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        wait(&self.stop, self.limit, self.inner.read(buf))
    }
}

impl<T: AsyncWrite + Unpin> Write for Half<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        wait(&self.stop, self.limit, self.inner.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        wait(&self.stop, self.limit, self.inner.flush())
    }
}

impl<T: AsyncWrite + Unpin + Send> WriteEnd for Half<T> {
    fn close(&mut self) {
        let _ = wait(&self.stop, self.limit, self.inner.shutdown());
    }
}

/// A node's two libp2p identities.
pub struct P2p {
    /// Lasting. Other nodes reach us here, and we introduce ourselves from here.
    pub home: Endpoint,
    /// New every time the node starts. Fragments are stored and collected from here, so
    /// the nodes holding them do not see the identity that belongs to our key.
    pub away: Endpoint,
}

impl P2p {
    pub fn start(
        secret: &SecretKey,
        port: u16,
        relay: Option<Multiaddr>,
        on_stream: impl Fn(P2pStream) + Send + 'static,
    ) -> Result<P2p, String> {
        Ok(P2p {
            home: Endpoint::start(lasting_identity(secret), port, relay.clone(), Some(Box::new(on_stream)))?,
            away: Endpoint::start(Keypair::generate_ed25519(), 0, relay, None)?,
        })
    }

    pub fn set_relay(&self, relay: Option<Multiaddr>) {
        self.home.send(Command::SetRelay(relay.clone()));
        self.away.send(Command::SetRelay(relay));
    }

    pub fn stop(&self) {
        self.home.send(Command::Stop);
        self.away.send(Command::Stop);
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    relay: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    identify: identify::Behaviour,
    stream: libp2p_stream::Behaviour,
}

fn identify(keys: &Keypair) -> identify::Behaviour {
    // Peers learn our addresses from the announce, not from every connection.
    identify::Behaviour::new(
        identify::Config::new("/amny/2".into(), keys.public())
            .with_agent_version("amny".into())
            .with_hide_listen_addrs(true),
    )
}

enum Command {
    Dial { peer: PeerId, addresses: Vec<Multiaddr>, noted: oneshot::Sender<()> },
    SetRelay(Option<Multiaddr>),
    Stop,
}

#[derive(Clone, Copy, PartialEq)]
enum Link {
    Dialing,
    /// Since when, and the relay's address.
    Relayed(Instant, Option<IpAddr>),
    /// A direct connection exists, but a relayed one has not finished closing.
    Switching,
    Direct(Option<IpAddr>),
    Failed,
}

impl Link {
    fn ip(self) -> Option<IpAddr> {
        match self {
            Link::Relayed(_, ip) | Link::Direct(ip) => ip,
            _ => None,
        }
    }
}

/// An open connection to a peer.
struct Connection {
    /// Since when it has been relayed. None if it is direct.
    relayed: Option<Instant>,
    ip: Option<IpAddr>,
}

/// The address a connection really uses, which is the relay's if there is one.
fn remote_ip(endpoint: &ConnectedPoint) -> Option<IpAddr> {
    let address = match endpoint {
        ConnectedPoint::Dialer { address, .. } => address,
        ConnectedPoint::Listener { local_addr, .. } if endpoint.is_relayed() => local_addr,
        ConnectedPoint::Listener { send_back_addr, .. } => send_back_addr,
    };
    match address.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(ip.into()),
        _ => None,
    }
}

type OnStream = Box<dyn Fn(P2pStream) + Send>;

pub struct Endpoint {
    id: PeerId,
    control: libp2p_stream::Control,
    commands: mpsc::UnboundedSender<Command>,
    links: watch::Receiver<HashMap<PeerId, Link>>,
    addresses: watch::Receiver<Vec<String>>,
    settled: watch::Receiver<bool>,
}

impl Endpoint {
    fn start(keys: Keypair, port: u16, relay: Option<Multiaddr>, on_stream: Option<OnStream>) -> Result<Endpoint, String> {
        let inside = runtime().enter();
        let id = keys.public().to_peer_id();
        let fail = |e: String| format!("Could not start libp2p: {}", e);
        let mut swarm = SwarmBuilder::with_existing_identity(keys)
            .with_tokio()
            .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
            .map_err(|e| fail(e.to_string()))?
            .with_relay_client(noise::Config::new, yamux::Config::default)
            .map_err(|e| fail(e.to_string()))?
            .with_behaviour(|keys, relay| Behaviour {
                relay,
                dcutr: dcutr::Behaviour::new(keys.public().to_peer_id()),
                identify: identify(keys),
                stream: libp2p_stream::Behaviour::new(),
            })
            .map_err(|e| fail(e.to_string()))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_TIMEOUT))
            .with_connection_timeout(DIAL_TIMEOUT)
            .build();

        let listen = |port: u16| Multiaddr::from(Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(port));
        swarm
            .listen_on(listen(port))
            .or_else(|_| swarm.listen_on(listen(0)))
            .map_err(|e| fail(e.to_string()))?;

        let (links_tx, links) = watch::channel(HashMap::<PeerId, Link>::new());
        let mut control = swarm.behaviour().stream.new_control();
        let reachable = on_stream.is_some();
        if let Some(on_stream) = on_stream {
            let mut incoming = control.accept(PROTOCOL).map_err(|e| fail(e.to_string()))?;
            let links = links.clone();
            tokio::spawn(async move {
                while let Some((peer, stream)) = incoming.next().await {
                    let link = links.borrow().get(&peer).copied();
                    on_stream(P2pStream::new(peer, link, stream));
                }
            });
        }

        let (command_tx, commands) = mpsc::unbounded_channel();
        let (addresses_tx, addresses) = watch::channel(Vec::new());
        let (settled_tx, settled) = watch::channel(relay.is_none());
        let driver = Driver {
            id, swarm, commands, reachable, relay,
            links: links_tx,
            addresses: addresses_tx,
            settled: settled_tx,
            identified: HashSet::new(),
            connections: HashMap::new(),
            dialing: HashMap::new(),
            reservation: None,
        };
        tokio::spawn(driver.run());
        drop(inside);

        let endpoint = Endpoint { id, control, commands: command_tx, links, addresses, settled };
        if reachable {
            // Do not introduce ourselves before we know our own address.
            endpoint.wait_for_address(DIAL_TIMEOUT, |_| true);
        }
        Ok(endpoint)
    }

    fn send(&self, command: Command) {
        let _ = self.commands.send(command); // fails only once the endpoint has stopped
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    /// Where others can reach this endpoint right now, relayed address first.
    pub fn addresses(&self) -> Vec<String> {
        self.addresses.borrow().clone()
    }

    /// The address through the relay, once the relay has accepted us.
    pub fn relayed_address(&self) -> Option<String> {
        self.addresses().into_iter().find(|a| a.contains("/p2p-circuit/"))
    }

    /// Waits until the relay has accepted us. False if that takes longer than `limit`.
    pub fn wait_for_relay(&self, limit: Duration) -> bool {
        self.wait_for_address(limit, |a| a.contains("/p2p-circuit/"))
    }

    fn wait_for_address(&self, limit: Duration, wanted: impl Fn(&str) -> bool) -> bool {
        let mut addresses = self.addresses.clone();
        runtime().block_on(async move {
            let found = addresses.wait_for(|all| all.iter().any(|a| wanted(a)));
            matches!(timeout(limit, found).await, Ok(Ok(_)))
        })
    }

    /// Whether the connection to the peer at `addresses` is direct. None if there is none.
    pub fn is_direct(&self, addresses: &[String]) -> Option<bool> {
        let peer = addresses.first()?.parse().ok().and_then(|a| target(&a))?;
        match self.links.borrow().get(&peer)? {
            Link::Direct(_) | Link::Switching => Some(true),
            Link::Relayed(..) => Some(false),
            _ => None,
        }
    }

    /// Opens a stream to the peer at `addresses`, connecting to it first if needed.
    pub fn open(&self, addresses: &[String]) -> Result<P2pStream, String> {
        let addresses: Vec<Multiaddr> = valid_addresses(addresses.to_vec()).iter().filter_map(|a| a.parse().ok()).collect();
        let peer = addresses.first().and_then(target).ok_or("No usable libp2p address")?;
        if peer == self.id {
            return Err("That address is this node itself".to_string());
        }
        runtime().block_on(async {
            for _ in 0..2 {
                self.connect(peer, addresses.clone()).await?;
                let mut links = self.links.clone();
                let link = links.borrow().get(&peer).copied();
                let mut control = self.control.clone();
                if let Ok(Ok(stream)) = timeout(DIAL_TIMEOUT, control.open_stream(peer, PROTOCOL)).await {
                    return Ok(P2pStream::new(peer, link, stream));
                }
                // The connection may just have dropped. Trying again makes sense once we know.
                let _ = timeout(Duration::from_secs(1), links.wait_for(|l| l.get(&peer).copied() != link)).await;
            }
            Err("The node did not accept a stream through libp2p".to_string())
        })
    }

    /// Makes sure there is a connection to `peer`, a direct one if that can be had.
    async fn connect(&self, peer: PeerId, addresses: Vec<Multiaddr>) -> Result<(), String> {
        let failed = || "Could not connect through libp2p".to_string();
        let _ = timeout(DIAL_TIMEOUT, self.settled.clone().wait_for(|settled| *settled)).await;
        self.dial(peer, addresses.clone()).await?;

        let mut links = self.links.clone();
        let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT * 2;
        loop {
            let link = links.borrow_and_update().get(&peer).copied();
            let patience = match link {
                Some(Link::Direct(_)) => return Ok(()),
                Some(Link::Relayed(since, _)) if since.elapsed() >= HOLE_PUNCH_TIME => return Ok(()),
                Some(Link::Relayed(since, _)) => HOLE_PUNCH_TIME.saturating_sub(since.elapsed()),
                Some(Link::Dialing | Link::Switching) => deadline.saturating_duration_since(tokio::time::Instant::now()),
                Some(Link::Failed) => return Err(failed()),
                None => Duration::ZERO,
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(failed());
            }
            if link.is_none() {
                // There was a connection when we asked, so none was made. It is gone now.
                self.dial(peer, addresses.clone()).await?;
            } else {
                let _ = timeout(patience, links.changed()).await;
            }
        }
    }

    /// Asks for a connection to `peer`, unless there is one. Its link says how that goes.
    async fn dial(&self, peer: PeerId, addresses: Vec<Multiaddr>) -> Result<(), String> {
        let (noted_tx, noted) = oneshot::channel();
        self.send(Command::Dial { peer, addresses, noted: noted_tx });
        noted.await.map_err(|_| "libp2p has stopped".to_string())
    }
}

/// Runs one endpoint until it is told to stop.
struct Driver {
    id: PeerId,
    swarm: Swarm<Behaviour>,
    commands: mpsc::UnboundedReceiver<Command>,
    links: watch::Sender<HashMap<PeerId, Link>>,
    addresses: watch::Sender<Vec<String>>,
    /// Whether the relay has told us our public address, or cannot. libp2p gives up on
    /// hole punching if we do not know that address when a relayed connection opens.
    settled: watch::Sender<bool>,
    /// Peers that have told us how they see us, for as long as we are connected to them.
    identified: HashSet<PeerId>,
    connections: HashMap<PeerId, HashMap<ConnectionId, Connection>>,
    /// Connections we asked for. Hole punching makes attempts of its own, not listed here.
    dialing: HashMap<PeerId, ConnectionId>,
    /// Whether others should be able to reach this endpoint.
    reachable: bool,
    relay: Option<Multiaddr>,
    reservation: Option<ListenerId>,
}

impl Driver {
    async fn run(mut self) {
        let mut check_relay = tokio::time::interval(RELAY_RETRY);
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.on_event(event),
                _ = check_relay.tick() => self.keep_relay(),
                command = self.commands.recv() => match command {
                    Some(Command::Dial { peer, addresses, noted }) => {
                        self.dial(peer, addresses);
                        let _ = noted.send(());
                    }
                    Some(Command::SetRelay(relay)) => {
                        if let Some(listener) = self.reservation.take() {
                            self.swarm.remove_listener(listener);
                        }
                        self.relay = relay;
                        self.settled.send_replace(self.relay.is_none() || self.knows_public_address());
                        self.keep_relay();
                        self.publish_addresses();
                    }
                    Some(Command::Stop) | None => return,
                },
            }
        }
    }

    fn set_link(&self, peer: PeerId, link: Option<Link>) {
        self.links.send_modify(|links| match link {
            Some(link) => { links.insert(peer, link); }
            None => { links.remove(&peer); }
        });
    }

    fn dial(&mut self, peer: PeerId, addresses: Vec<Multiaddr>) {
        if self.connections.contains_key(&peer) || self.dialing.contains_key(&peer) {
            return;
        }
        // Not NotDialing: a hole punching attempt can outlive the relayed connection it
        // was meant to replace, and waiting for it would not bring that one back.
        let options = DialOpts::peer_id(peer)
            .addresses(addresses)
            .condition(PeerCondition::Disconnected)
            .build();
        self.dialing.insert(peer, options.connection_id());
        self.set_link(peer, Some(Link::Dialing));
        if self.swarm.dial(options).is_err() {
            self.dialing.remove(&peer);
            self.set_link(peer, Some(Link::Failed));
        }
    }

    /// Stays connected to the relay. It also tells us our public address, which hole
    /// punching needs, so the endpoint that nobody has to reach does this too.
    fn keep_relay(&mut self) {
        let Some(relay) = self.relay.clone() else { return };
        if self.reachable {
            if self.reservation.is_none() {
                self.reservation = self.swarm.listen_on(relay.with(Protocol::P2pCircuit)).ok();
            }
        } else if target(&relay).is_some_and(|id| !self.connections.contains_key(&id)) {
            let _ = self.swarm.dial(relay);
        }
    }

    fn is_relay(&self, peer: &PeerId) -> bool {
        self.relay.as_ref().and_then(target).as_ref() == Some(peer)
    }

    fn knows_public_address(&self) -> bool {
        self.identified.iter().any(|peer| self.is_relay(peer))
    }

    fn publish_addresses(&self) {
        if !self.reachable { return; }
        let ours = |a: Multiaddr| a.with_p2p(self.id).ok().map(|a| a.to_string());
        let is_relayed = |a: &Multiaddr| a.iter().any(|p| p == Protocol::P2pCircuit);
        let listeners: Vec<&Multiaddr> = self.swarm.listeners().collect();

        let relayed = listeners
            .iter()
            .find(|a| is_relayed(a) && self.knows_public_address())
            .and_then(|a| ours((*a).clone()));
        let port = listeners.iter().filter(|a| !is_relayed(a)).find_map(|a| a.iter().find_map(|p| match p {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        }));
        let ip = local_ip().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let direct = port.and_then(|port| ours(Multiaddr::from(ip).with(Protocol::Tcp(port))));
        self.addresses.send_replace(relayed.into_iter().chain(direct).collect());
    }

    fn on_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                if self.dialing.get(&peer_id) == Some(&connection_id) {
                    self.dialing.remove(&peer_id);
                }
                let connections = self.connections.entry(peer_id).or_default();
                let relayed = endpoint.is_relayed().then(Instant::now);
                connections.insert(connection_id, Connection { relayed, ip: remote_ip(&endpoint) });
                // libp2p picks a connection at random, so once one is direct drop the rest.
                if !endpoint.is_relayed() {
                    for (id, _) in connections.iter().filter(|(_, c)| c.relayed.is_some()) {
                        self.swarm.close_connection(*id);
                    }
                }
                self.update_link(peer_id);
            }
            SwarmEvent::ConnectionClosed { peer_id, connection_id, .. } => {
                if let Some(connections) = self.connections.get_mut(&peer_id) {
                    connections.remove(&connection_id);
                    if connections.is_empty() {
                        self.connections.remove(&peer_id);
                        self.identified.remove(&peer_id);
                        self.settle_without(&peer_id);
                    }
                }
                self.update_link(peer_id);
            }
            SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), connection_id, .. } => {
                self.settle_without(&peer);
                if self.dialing.get(&peer) == Some(&connection_id) {
                    self.dialing.remove(&peer);
                    if !self.connections.contains_key(&peer) {
                        self.set_link(peer, Some(Link::Failed));
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, .. })) => {
                self.identified.insert(peer_id);
                if self.is_relay(&peer_id) {
                    self.settled.send_replace(true);
                    self.publish_addresses();
                }
            }
            SwarmEvent::ListenerClosed { listener_id, .. } => {
                if self.reservation == Some(listener_id) {
                    self.reservation = None; // keep_relay asks again
                    self.settled.send_replace(true);
                }
                self.publish_addresses();
            }
            SwarmEvent::NewListenAddr { .. } | SwarmEvent::ExpiredListenAddr { .. } => self.publish_addresses(),
            _ => {}
        }
    }

    /// Lets connections go ahead if `peer` is the relay and cannot be reached.
    fn settle_without(&self, peer: &PeerId) {
        if self.is_relay(peer) {
            self.settled.send_replace(true);
        }
    }

    fn update_link(&self, peer: PeerId) {
        let link = match self.connections.get(&peer) {
            None => self.dialing.get(&peer).map(|_| Link::Dialing),
            Some(connections) => {
                let direct = connections.values().find(|c| c.relayed.is_none());
                Some(match connections.values().filter_map(|c| Some((c.relayed?, c.ip))).min() {
                    None => Link::Direct(direct.and_then(|c| c.ip)),
                    Some(_) if direct.is_some() => Link::Switching,
                    Some((since, ip)) => Link::Relayed(since, ip),
                })
            }
        };
        self.set_link(peer, link);
    }
}

#[derive(NetworkBehaviour)]
struct RelayBehaviour {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
}

/// Runs a relay in the background and returns the address nodes need to use it.
/// `public_ip` is the address nodes connect to, which the machine may not know itself.
pub fn start_relay(keys: Keypair, public_ip: IpAddr, port: u16, bytes_per_connection: u64) -> Result<String, String> {
    // libp2p's own limits are meant for coordinating hole punching only: 16 connections
    // at a time and 128 KiB each. Where hole punching fails, we carry the files.
    let count = |n| NonZeroU32::new(n).expect("not zero");
    let limits = relay::Config {
        max_reservations: 1024,
        max_circuits: 1024,
        max_circuits_per_peer: 128,
        max_circuit_duration: Duration::from_secs(60 * 60),
        max_circuit_bytes: bytes_per_connection,
        reservation_rate_limiters: Vec::new(),
        circuit_src_rate_limiters: Vec::new(),
        ..Default::default()
    }
    // Bursts allowed per IP address, and how soon each used one comes back.
    .reservation_rate_per_ip(count(120), Duration::from_secs(1))
    .circuit_src_per_ip(count(600), Duration::from_millis(100));

    runtime().block_on(async {
        let id = keys.public().to_peer_id();
        let mut swarm = SwarmBuilder::with_existing_identity(keys)
            .with_tokio()
            .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
            .map_err(|e| e.to_string())?
            .with_behaviour(|keys| RelayBehaviour { relay: relay::Behaviour::new(id, limits), identify: identify(keys) })
            .map_err(|e| e.to_string())?
            .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_TIMEOUT))
            .build();
        swarm
            .listen_on(Multiaddr::from(Ipv4Addr::UNSPECIFIED).with(Protocol::Tcp(port)))
            .map_err(|_| format!("Port {} is already in use.", port))?;
        let port = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                if let Some(Protocol::Tcp(port)) = address.iter().nth(1) { break port; }
            }
        };
        let address = Multiaddr::from(public_ip).with(Protocol::Tcp(port));
        swarm.add_external_address(address.clone());
        tokio::spawn(async move { loop { swarm.select_next_some().await; } });
        Ok(address.with(Protocol::P2p(id)).to_string())
    })
}
