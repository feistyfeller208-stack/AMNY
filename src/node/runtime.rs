use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::box_::SecretKey;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::BuildHasher;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto::keys::KeyPair;
use crate::henzi::fragment::{is_valid_position, now_secs, Fragment, FRAGMENT_VERSION};
use crate::network::channel::{is_password_problem, mark_passed_along, Channel, Wire};
use crate::network::nodes::{distance, network_of, Distance, Holder, NodeEntry, NodeTable, Origin};
use crate::network::p2p::{first_ip, parse_relay, Endpoint, P2p};
use crate::network::password::JoinPassword;
use crate::network::protocol::{read_frame, write_frame, Message, VERSION};
use crate::node::forward::{pipe, FORWARD_IDLE, MAX_FORWARDS};
use crate::node::places::{Place, Places};

pub const DEFAULT_PORT: u16 = 7777;
pub const DEFAULT_MAX_STORE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;
const GOSSIP_INTERVAL_SECS: u64 = 15;
const MAX_GOSSIP_PER_ROUND: usize = 16;
/// How many nodes that announce themselves are tried at once. The others wait their turn.
const MAX_CHECKS: usize = 32;
const MAX_CHECKS_PER_NETWORK: usize = 4;
/// How many connections a node takes at once, and how many of those that have not shown yet
/// that they may join. Each one costs a thread.
const MAX_CONNECTIONS: usize = 256;
const MAX_HANDSHAKES: usize = 64;
/// When there is no room left, a connection not used for this long gives up its place.
const CONNECTION_IDLE: Duration = Duration::from_secs(120);
/// The libp2p port is this much above the node's own, so it stays the same.
const P2P_PORT_OFFSET: u16 = 10_000;
const HEADER_SIZE: usize = 1 + 8 + 32; // version + expires_at + token_hash
const PASSWORD_FILE: &str = "join.password";

#[derive(Serialize, Deserialize, Default)]
struct Settings {
    store_limit_bytes: Option<u64>,
    advertised_addr: Option<String>,
    relay: Option<String>,
}

fn load_settings(dir: &std::path::Path) -> Settings {
    fs::read_to_string(dir.join("settings.json"))
        .ok()
        .and_then(|d| serde_json::from_str(&d).ok())
        .unwrap_or_default()
}

pub struct FragmentStore {
    dir: PathBuf,
    index: HashMap<String, (u64, u64)>, 
    bytes: u64,
    max_bytes: u64,
}

impl FragmentStore {
    pub fn open(dir: PathBuf, max_bytes: u64) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("Cannot create fragment folder: {}", e))?;
        let mut index = HashMap::new();
        let mut bytes = 0u64;

        let entries = fs::read_dir(&dir).map_err(|e| format!("Cannot read fragment folder: {}", e))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            if name.ends_with(".tmp") {
                let _ = fs::remove_file(&path);
                continue;
            }
            let position = match name.strip_suffix(".frag") {
                Some(p) if is_valid_position(p) => p.to_string(),
                _ => {
                    let _ = fs::remove_file(&path); 
                    continue;
                }
            };
            
            let mut head = [0u8; HEADER_SIZE];
            if fs::File::open(&path).and_then(|mut f| f.read_exact(&mut head)).is_err() {
                let _ = fs::remove_file(&path); 
                continue;
            }
            
            let version = head[0];
            let expires = u64::from_be_bytes(head[1..9].try_into().unwrap());
            
            if version != FRAGMENT_VERSION {
                let _ = fs::remove_file(&path);
                continue;
            }
            // Nothing is stored for longer. If it says so, this computer's clock was changed.
            let expires = expires.min(now_secs() + MAX_TTL_SECS);

            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            index.insert(position, (expires, size));
            bytes += size;
        }
        Ok(FragmentStore { dir, index, bytes, max_bytes })
    }

    fn path_for(&self, position: &str) -> PathBuf {
        self.dir.join(format!("{}.frag", position))
    }

    pub fn put(&mut self, position: &str, f: &Fragment) -> Result<(), String> {
        if !is_valid_position(position) {
            return Err("Invalid position".to_string());
        }
        let new_size = HEADER_SIZE as u64 + f.data.len() as u64;
        let old_size = self.index.get(position).map(|(_, s)| *s).unwrap_or(0);
        
        if self.index.contains_key(position) {
            if let Some(existing) = self.get(position) {
                if existing.data == f.data {
                    return Ok(()); 
                } else {
                    return Err("Position is already occupied by a live fragment".to_string());
                }
            }
        }

        if self.bytes - old_size + new_size > self.max_bytes {
            return Err("Store full".to_string());
        }

        let tmp = self.dir.join(format!("{}.tmp", position));
        let write = || -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&[f.version])?;
            file.write_all(&f.expires_at.to_be_bytes())?;
            file.write_all(&f.token_hash)?;
            file.write_all(&f.data)?;
            file.flush()?;
            Ok(())
        };
        if let Err(e) = write() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Disk write failed: {}", e));
        }
        fs::rename(&tmp, self.path_for(position)).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("Disk write failed: {}", e)
        })?;

        self.bytes = self.bytes - old_size + new_size;
        self.index.insert(position.to_string(), (f.expires_at, new_size));
        Ok(())
    }

    pub fn get(&self, position: &str) -> Option<Fragment> {
        if !is_valid_position(position) {
            return None;
        }
        let (expires, _) = *self.index.get(position)?;
        if expires < now_secs() {
            return None;
        }
        let mut data = fs::read(self.path_for(position)).ok()?;
        if data.len() < HEADER_SIZE {
            return None;
        }
        
        let version = data[0];
        let expires_at = u64::from_be_bytes(data[1..9].try_into().ok()?);
        let mut token_hash = [0u8; 32];
        token_hash.copy_from_slice(&data[9..41]);
        
        let body = data.split_off(HEADER_SIZE);
        
        Some(Fragment {
            version,
            expires_at,
            token_hash,
            data: body,
        })
    }

    /// Drops a position from the index and gives its space back.
    fn forget(&mut self, position: &str) {
        if let Some((_, size)) = self.index.remove(position) {
            self.bytes = self.bytes.saturating_sub(size);
        }
    }

    pub fn delete(&mut self, position: &str, token: &[u8; 32]) -> Result<(), String> {
        if !is_valid_position(position) {
            return Err("Invalid position".to_string());
        }

        let mut stored_hash = [0u8; 32];
        let mut head = [0u8; HEADER_SIZE];
        match fs::File::open(self.path_for(position)) {
            Ok(mut f) => {
                if f.read_exact(&mut head).is_err() || head[0] != FRAGMENT_VERSION {
                    let _ = fs::remove_file(self.path_for(position));
                    self.forget(position);
                    return Ok(());
                }
                stored_hash.copy_from_slice(&head[9..41]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.forget(position);
                return Ok(());
            }
            // It is still there and takes up room, so keep counting it.
            Err(e) => return Err(format!("Cannot open the fragment: {}", e)),
        }

        let mut h = Sha256::new();
        h.update(token);
        let mut incoming_hash = [0u8; 32];
        incoming_hash.copy_from_slice(&h.finalize());

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= stored_hash[i] ^ incoming_hash[i];
        }
        if diff != 0 {
            return Err("Security: refused delete, wrong token".to_string());
        }

        self.forget(position);
        let _ = fs::remove_file(self.path_for(position));
        Ok(())
    }

    pub fn purge_expired(&mut self) -> usize {
        let now = now_secs();
        let expired: Vec<String> = self
            .index
            .iter()
            .filter(|(_, (exp, _))| *exp < now)
            .map(|(p, _)| p.clone())
            .collect();
        let n = expired.len();
        for p in expired {
            let _ = fs::remove_file(self.path_for(&p));
            self.forget(&p);
        }
        n
    }

    pub fn count(&self) -> usize { self.index.len() }
    pub fn bytes(&self) -> u64 { self.bytes }
    pub fn max_bytes(&self) -> u64 { self.max_bytes }
    pub fn set_max_bytes(&mut self, bytes: u64) { self.max_bytes = bytes; }
    pub fn free_bytes(&self) -> u64 { self.max_bytes.saturating_sub(self.bytes) }
}

pub fn dial(host: &str, port: u16, connect_secs: u64) -> Result<TcpStream, String> {
    dial_if(host, port, connect_secs, |_| true)
}

/// Connects to a node we were told about, but not to a machine that is nearer to us than to
/// whoever told us. A name can lead anywhere, so this looks at what it stands for right now.
fn dial_node(e: &NodeEntry) -> Result<TcpStream, String> {
    dial_if(&e.ip, e.port, 3, |ip| distance(ip) >= e.told_from)
}

/// Whether a peer says it is anywhere else than where it comes from. That is fine, but may
/// not be true, so it must not see what we find there.
fn names_others(e: &NodeEntry, from: &Origin) -> bool {
    let own = |ip: IpAddr| from.ip.is_some_and(|from| from.to_canonical() == ip.to_canonical());
    let elsewhere = e.has_direct_address() && !e.ip.parse().is_ok_and(own);
    let nearer = || e.p2p.iter().any(|a| first_ip(a).is_some_and(|ip| distance(ip) < e.told_from));
    e.told_from != Distance::ThisMachine && (elsewhere || nearer())
}

fn dial_if(host: &str, port: u16, connect_secs: u64, allowed: impl Fn(IpAddr) -> bool) -> Result<TcpStream, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("Cannot resolve '{}'", host))?
        .find(|a| allowed(a.ip()))
        .ok_or(format!("Cannot resolve '{}'", host))?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(connect_secs))
        .map_err(|_| format!("Could not connect to {}:{}", host, port))?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(60))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(60))).ok();
    Ok(stream)
}

pub fn parse_addr(input: &str) -> Result<(String, u16), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Empty address".to_string());
    }
    match input.rsplit_once(':') {
        Some((host, port)) => {
            let port: u16 = port.parse().map_err(|_| format!("Bad port in '{}'", input))?;
            if host.is_empty() {
                return Err(format!("Missing host in '{}'", input));
            }
            Ok((host.to_string(), port))
        }
        None => Ok((input.to_string(), DEFAULT_PORT)),
    }
}

/// Splits an advertised address into host and port. Without a port, `default_port` is used.
fn parse_advertised(addr: &str, default_port: u16) -> Result<(String, u16), String> {
    let addr = addr.trim();
    let (host, port) = if addr.contains(':') {
        parse_addr(addr)?
    } else {
        (addr.to_string(), default_port)
    };
    if host.is_empty() || host.contains(':') || host.contains(char::is_whitespace) || port == 0 {
        return Err(format!("'{}' is not a valid address. Use host or host:port", addr));
    }
    Ok((host, port))
}

/// How many nodes we ask to connect us to one that they say they cannot reach.
const MAX_REFUSALS: usize = 2;
/// How many we ask if they are busy, and how long we keep trying. Asking everyone would show
/// our address to everyone.
const MAX_BUSY: usize = 3;
const BUSY_PATIENCE: Duration = Duration::from_secs(30);
/// After this long, we ask others instead. They may only say that they are busy.
const BELIEVE_BUSY: Duration = Duration::from_secs(5);
/// How many connections a transfer keeps open. It must not fill a node in between on its own.
const MAX_OPEN: usize = 16;
/// How long one may stay open without being used. The node in between gives the place of an
/// unused one away, and we should have closed it before that.
const KEEP_OPEN: Duration = Duration::from_secs(20);
/// With this many other nodes, a sender does not need the first of the two that the receiver
/// goes through. With one more, it does not need the second either.
const ENOUGH_TO_SPARE_ONE: usize = 4;

/// Our connections to the nodes that hold fragments, for one transfer. They go through
/// another node, so that the holders do not see our IP address.
#[derive(Default)]
pub struct Pool {
    conns: HashMap<String, Conn>,
    dead: HashSet<String>,
    /// Holders that we did not get to because the nodes in between were busy.
    missed: HashSet<String>,
    /// Nodes that cannot pass our connections along.
    no_middle: HashSet<String>,
    /// How often a connection through a node did not work out. It may be lying to us.
    doubts: HashMap<String, usize>,
    /// Nodes that could not reach a holder that seemed fine to us.
    refused: HashSet<String>,
    /// Whether we may connect to holders ourselves, once we had to ask.
    may_be_seen: Option<bool>,
    /// Holders that we had to connect to ourselves, and those we left out because we may not.
    direct: HashSet<String>,
    skipped: HashSet<String>,
    /// The nodes that whoever collects goes through, best first. Both sides know them, so
    /// the sender can keep them free of fragments. The second is there for when the first
    /// cannot reach a holder, or may be one itself.
    receivers_middles: Vec<String>,
    collecting: bool,
    /// Nodes we asked to pass us along, so they saw our address.
    asked: HashSet<String>,
    /// Nodes that turned out to hold fragments of this transfer.
    holding: HashSet<String>,
    /// How long we have waited for busy nodes since a connection last worked out.
    waited: Duration,
}

struct Conn {
    channel: Channel,
    /// The node in between.
    via: Option<String>,
    used: Instant,
}

/// Why a node does not pass us along.
enum Refusal {
    /// It does pass connections along, but not this one.
    Unreachable(String),
    /// It is an older version, or something else went wrong.
    NoMiddle,
    Offline,
    /// It has no room right now. That says nothing about the holder.
    Busy,
}

/// Why we did not get to a holder.
enum Missed {
    Offline(String),
    Busy,
    /// It would have seen our IP address.
    Skipped,
}

impl Pool {
    pub fn new() -> Self {
        Pool::default()
    }

    pub fn for_sending(receivers_middles: Vec<String>) -> Self {
        Pool { receivers_middles, ..Pool::default() }
    }

    pub fn for_collecting(receivers_middles: Vec<String>) -> Self {
        Pool { receivers_middles, collecting: true, ..Pool::default() }
    }

    /// The keys of the nodes that did not answer, or that we could not get to.
    pub fn unreachable(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.dead.union(&self.missed).cloned().collect();
        keys.sort();
        keys
    }

    /// How many holders saw our IP address, because no other node could pass us along.
    pub fn seen_by(&self) -> usize { self.direct.len() }

    /// How many holders we left out, because they would have seen our IP address.
    pub fn skipped(&self) -> usize { self.skipped.len() }

    /// Whether some of what we stored is still at nodes that we cannot get to now.
    pub fn left_behind(&self) -> bool {
        !self.dead.is_empty() || !self.missed.is_empty() || self.skipped.iter().any(|key| self.holding.contains(key))
    }

    /// The nodes that saw our IP address because we asked them to pass us along.
    pub fn asked(&self) -> Vec<String> { self.asked.iter().cloned().collect() }

    /// Whether a node in between, which sees our address, may also hold fragments of this
    /// file. If we collect it, we can only tell by what the sender must have done.
    pub fn middle_may_hold(&self, node: &Node) -> bool {
        self.asked.iter().any(|key| self.holding.contains(key) || (self.collecting && !self.is_spared(node, key)))
    }

    /// Whether the sender has most likely stored nothing at this node, so we need not ask it.
    fn is_spared(&self, node: &Node, key: &str) -> bool {
        let spared = self.receivers_middles.iter().position(|k| k == key).is_some_and(|i| node.node_count() >= ENOUGH_TO_SPARE_ONE + i);
        spared && !self.holding.contains(key)
    }

    /// Whether to delete at this holder too. The sender may have known other nodes than we do,
    /// so even one that should hold nothing is asked, as long as the other one of the two can
    /// pass us along. Otherwise that would only show our address to one that does hold something.
    pub fn should_delete_at(&self, node: &Node, holder: &Holder) -> bool {
        let Holder::Remote(e) = holder else { return true };
        !self.is_spared(node, &e.public_key) || self.receivers_middles.iter().all(|key| self.is_spared(node, key))
    }

    /// The nodes in between go last, ours as well as the receiver's. They see an address, so
    /// with enough other nodes they should not hold any of the fragments. The receiver counts
    /// on that without knowing what we did, so its nodes go after ours.
    pub fn middles_last(&mut self, node: &Node, mut holders: Vec<Holder>) -> Vec<Holder> {
        let first = self.middles(node, None).into_iter().next().map(|e| e.public_key);
        holders.sort_by_key(|h| match h {
            Holder::Local => 0,
            Holder::Remote(e) => {
                let key = &e.public_key;
                let ours = first.as_ref() == Some(key) || self.asked.contains(key);
                let theirs = self.receivers_middles.iter().rev().position(|k| k == key).map_or(0, |i| i + 1);
                self.is_spared(node, key) as usize * 100 + ours as usize * 10 + theirs
            }
        });
        holders
    }

    /// The nodes that could connect us to `to`, best first.
    fn middles(&self, node: &Node, to: Option<&NodeEntry>) -> Vec<NodeEntry> {
        let mut nodes = node.known_nodes();
        let kept = node.middles();
        // An older version cannot do it, so it need not see our address.
        nodes.retain(|e| e.checked && e.version != Some(0) && !self.no_middle.contains(&e.public_key) && to.is_none_or(|to| to.public_key != e.public_key));
        let receivers = |e: &NodeEntry| self.receivers_middles.iter().position(|k| *k == e.public_key);
        let doubts = |e: &NodeEntry| self.doubts.get(&e.public_key).copied().unwrap_or(0);
        let kept_at = |e: &NodeEntry| kept.iter().position(|k| *k == e.public_key).unwrap_or(usize::MAX);
        let fine = |e: &NodeEntry| e.failures == 0 && doubts(e) == 0;
        nodes.sort_by_cached_key(|e| (
            receivers(e).filter(|_| self.collecting && fine(e)).unwrap_or(usize::MAX),
            // Two nodes in one network may well belong to the same person.
            to.is_some_and(|to| to.same_network(e)),
            match (fine(e) || kept_at(e) != usize::MAX, !self.collecting && receivers(e).is_some()) {
                (true, false) => 0,
                (true, true) => 1, // it would see both the sender and the receiver
                (false, _) => 2,
            },
            kept_at(e),
            doubts(e),
            e.failures,
            // Otherwise the relay would have to carry everything twice.
            node.p2p().is_some_and(|p2p| p2p.home.is_direct(&e.p2p) == Some(false)),
            // Any order will do, but always the same one, so that few nodes see our address.
            node.middle_order.hash_one(&e.public_key),
        ));
        nodes
    }

    /// Connects to a holder, and waits if the nodes in between are busy. Once we have waited
    /// long enough, one try has to do for each of the others.
    fn connect(&mut self, node: &Node, e: &NodeEntry) -> Result<Conn, Missed> {
        let mut pause = Duration::from_millis(250);
        loop {
            match self.connect_once(node, e) {
                Err(Missed::Busy) if self.waited < BUSY_PATIENCE => {
                    thread::sleep(pause);
                    self.waited += pause;
                    pause = (pause * 2).min(Duration::from_secs(4));
                }
                done => {
                    if done.is_ok() { self.waited = Duration::ZERO; }
                    return done;
                }
            }
        }
    }

    /// Connects to a holder through another node. We only go there ourselves if there is
    /// no node to ask, not if one says that it is busy or cannot reach the holder: a holder
    /// could arrange that to see who we are. And only if the person behind this node agrees.
    fn connect_once(&mut self, node: &Node, e: &NodeEntry) -> Result<Conn, Missed> {
        let working: HashSet<String> = self.conns.values().filter_map(|c| c.via.clone()).collect();
        let mut refusals: Vec<(String, String)> = Vec::new();
        let mut busy: Vec<String> = Vec::new();
        for middle in self.middles(node, Some(e)) {
            let answer = node.connect_through(&middle, e);
            if !matches!(answer, Err(Refusal::Offline)) { self.asked.insert(middle.public_key.clone()); }
            match answer {
                Ok(channel) => {
                    node.keep_middle(&middle.public_key);
                    // So the others were wrong. Unless they do work for other holders, that is no accident.
                    for (key, _) in refusals {
                        if !working.contains(&key) { self.doubt(node, key); }
                    }
                    return Ok(Conn { channel, via: Some(middle.public_key), used: Instant::now() });
                }
                Err(Refusal::NoMiddle | Refusal::Offline) => {
                    node.drop_middle(&middle.public_key);
                    self.no_middle.insert(middle.public_key);
                }
                Err(Refusal::Unreachable(why)) => refusals.push((middle.public_key, why)),
                Err(Refusal::Busy) => busy.push(middle.public_key),
            }
            if refusals.len() == MAX_REFUSALS || busy.len() == MAX_BUSY { break; }
        }
        if !busy.is_empty() && refusals.len() < MAX_REFUSALS {
            if self.waited >= BELIEVE_BUSY { busy.into_iter().for_each(|key| self.doubt(node, key)); }
            return Err(Missed::Busy);
        }
        if let Some((_, why)) = refusals.last().cloned() {
            // The holder is probably offline. But if we have not noticed that ourselves, it
            // happens twice, and nothing has worked through these nodes yet, it may be them.
            if working.is_empty() && e.failures == 0 {
                for (key, _) in refusals {
                    if !self.refused.insert(key.clone()) { self.doubt(node, key); }
                }
            }
            return Err(Missed::Offline(why));
        }
        if !*self.may_be_seen.get_or_insert_with(|| node.may_be_seen()) { return Err(Missed::Skipped); }
        let channel = node.connect_to(e).map_err(Missed::Offline)?;
        self.direct.insert(e.public_key.clone());
        Ok(Conn { channel, via: None, used: Instant::now() })
    }

    /// Asks others first from now on.
    fn doubt(&mut self, node: &Node, middle: String) {
        node.drop_middle(&middle);
        *self.doubts.entry(middle).or_default() += 1;
    }

    fn keep(&mut self, key: String, conn: Conn) {
        if self.conns.len() >= MAX_OPEN {
            let unused = self.conns.iter().min_by_key(|(_, c)| c.used).map(|(key, _)| key.clone());
            if let Some(key) = unused { self.conns.remove(&key); }
        }
        self.conns.insert(key, conn);
    }

    pub fn request(
        &mut self,
        node: &Node,
        e: &NodeEntry,
        msg: &Message,
        body: &[u8],
    ) -> Result<(Message, Vec<u8>), String> {
        let key = e.public_key.clone();
        if self.dead.contains(&key) {
            return Err(format!("Node {}... is unreachable", &key[..12]));
        }
        self.conns.retain(|_, c| c.used.elapsed() < KEEP_OPEN);
        let mut last_err = "Request failed".to_string();
        for _ in 0..2 {
            if !self.conns.contains_key(&key) {
                match self.connect(node, e) {
                    Ok(c) => self.keep(key.clone(), c),
                    Err(Missed::Busy) => {
                        self.missed.insert(key);
                        return Err("The nodes that could pass it along are busy".to_string());
                    }
                    Err(Missed::Skipped) => {
                        self.skipped.insert(key);
                        return Err("It would have seen our IP address".to_string());
                    }
                    Err(Missed::Offline(err)) => {
                        self.dead.insert(key);
                        return Err(err);
                    }
                }
            }
            let conn = self.conns.get_mut(&key).unwrap();
            match write_frame(&mut conn.channel, msg, body).and_then(|_| read_frame(&mut conn.channel)) {
                Ok(r) => {
                    conn.used = Instant::now();
                    return Ok(r);
                }
                Err(err) => {
                    if let Some(middle) = self.conns.remove(&key).and_then(|c| c.via) { self.doubt(node, middle); }
                    last_err = err;
                }
            }
        }
        self.dead.insert(key);
        Err(last_err)
    }
}

pub struct Node {
    pub my_hex: String,
    pub port: u16,
    pub dir: PathBuf,
    pub store: Mutex<FragmentStore>,
    pub table: Mutex<NodeTable>,
    pub started: u64,
    secret: SecretKey,
    advertised_addr: Mutex<Option<String>>,
    p2p: OnceLock<P2p>,
    /// The networks of the nodes being tried right now.
    checks: Mutex<Vec<String>>,
    /// Everyone connected to us, those that have not finished the handshake, and those we
    /// pass along.
    connections: Arc<Places>,
    handshakes: Arc<Places>,
    forwards: Arc<Places>,
    /// The nodes that pass ours along, the one to ask first in front. Each of them sees
    /// our IP address, so we keep to the same few as long as they work.
    middles: Mutex<Vec<String>>,
    middle_order: RandomState,
    /// Asks whether nodes that keep fragments may see our IP address.
    ask_to_be_seen: OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// None if everyone may join.
    password: RwLock<Option<Arc<JoinPassword>>>,
    /// The last node that turned out to be in another network, and what is wrong.
    password_problem: Mutex<Option<(String, String)>>,
    shutdown: AtomicBool,
}

impl Node {
    pub fn start(keys: &KeyPair, port: u16, dir: PathBuf) -> Result<Arc<Node>, String> {
        let settings = load_settings(&dir);
        let limit = settings.store_limit_bytes.unwrap_or(DEFAULT_MAX_STORE_BYTES);
        Node::start_with_limit(keys, port, dir, limit)
    }

    pub fn start_with_limit(keys: &KeyPair, port: u16, dir: PathBuf, max_store_bytes: u64) -> Result<Arc<Node>, String> {
        let my_hex = keys.public_key_hex();
        let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|_| {
            format!("Port {} is already in use.", port)
        })?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();

        fs::create_dir_all(&dir).map_err(|e| format!("Cannot create data folder: {}", e))?;
        let store = FragmentStore::open(dir.join("fragments"), max_store_bytes)?;
        let table = NodeTable::load(&dir.join("nodes.json"), &my_hex);
        let settings = load_settings(&dir);
        let password = JoinPassword::load(&dir.join(PASSWORD_FILE), &keys.secret)?;

        let node = Arc::new(Node {
            my_hex, port, dir,
            store: Mutex::new(store),
            table: Mutex::new(table),
            started: now_secs(),
            secret: keys.secret.clone(),
            advertised_addr: Mutex::new(settings.advertised_addr),
            p2p: OnceLock::new(),
            checks: Mutex::new(Vec::new()),
            connections: Places::new(MAX_CONNECTIONS, CONNECTION_IDLE),
            handshakes: Places::new(MAX_HANDSHAKES, CONNECTION_IDLE),
            forwards: Places::new(MAX_FORWARDS, FORWARD_IDLE),
            middles: Mutex::new(Vec::new()),
            middle_order: RandomState::new(),
            ask_to_be_seen: OnceLock::new(),
            password: RwLock::new(password.map(Arc::new)),
            password_problem: Mutex::new(None),
            shutdown: AtomicBool::new(false),
        });

        let accept = Arc::clone(&node);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if accept.is_shut_down() { break; }
                let Ok(stream) = stream else {
                    // Out of files, for example. Trying again at once would not help.
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                stream.set_nodelay(true).ok();
                let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
                accept.welcome(stream, peer_ip);
            }
        });

        let maint = Arc::clone(&node);
        thread::spawn(move || maint.maintenance_loop());

        Ok(node)
    }

    pub fn is_shut_down(&self) -> bool { self.shutdown.load(Ordering::SeqCst) }
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(p2p) = self.p2p() { p2p.stop(); }
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }

    /// Starts libp2p, which is then tried first for every connection. Plain TCP stays
    /// available, both to reach nodes without libp2p and as a fallback.
    pub fn enable_p2p(self: &Arc<Self>) -> Result<(), String> {
        let relay = self.relay().map(|r| parse_relay(&r)).transpose()?;
        let node = Arc::downgrade(self);
        let p2p = P2p::start(&self.secret, self.port.checked_add(P2P_PORT_OFFSET).unwrap_or(0), relay, move |stream| {
            if let Some(node) = node.upgrade() { node.welcome(stream, None); }
        })?;
        self.p2p.set(p2p).map_err(|_| "libp2p is already running".to_string())
    }

    pub fn p2p(&self) -> Option<&P2p> { self.p2p.get() }

    /// `ask` decides, once per transfer, whether we connect to the nodes that keep the
    /// fragments ourselves if no other node can pass us along. They then see our IP address.
    /// Without it, we never do.
    pub fn ask_before_being_seen(&self, ask: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.ask_to_be_seen.set(Box::new(ask));
    }

    fn may_be_seen(&self) -> bool { self.ask_to_be_seen.get().is_some_and(|ask| ask()) }

    /// Takes a connection somebody made to us, if there is room for it.
    fn welcome(self: &Arc<Self>, stream: impl Wire + 'static, peer_ip: Option<IpAddr>) {
        let (from, stop) = (stream.origin(), stream.stopper());
        let Some(place) = self.connections.take(&from, Arc::clone(&stop)) else { return };
        let Some(handshake) = self.handshakes.take(&from, stop) else { return };
        let node = Arc::clone(self);
        // If there is no thread to be had, the connection just closes.
        let _ = thread::Builder::new().spawn(move || handle_connection(node, stream, peer_ip, place, handshake));
    }

    /// Where we may connect to a node through libp2p. Two nodes in one home often find each
    /// other through a relay outside, so their addresses there are fine. Those on this
    /// machine are not, apart from a relay that we use anyway.
    fn p2p_to(&self, e: &NodeEntry) -> Vec<String> {
        if e.told_from == Distance::ThisMachine { return e.p2p.clone(); }
        let relay = self.relay();
        let through_ours = |a: &str| relay.as_ref().is_some_and(|relay| a.starts_with(relay.as_str()));
        let allowed = |a: &str| first_ip(a).is_some_and(|ip| distance(ip) >= Distance::HomeNetwork) || through_ours(a);
        e.p2p.iter().filter(|a| allowed(a)).cloned().collect()
    }

    fn p2p_addresses(&self) -> Vec<String> {
        self.p2p().map(|p| p.home.addresses()).unwrap_or_default()
    }

    pub fn relay(&self) -> Option<String> { load_settings(&self.dir).relay }

    /// Sets the relay that makes this node reachable behind a router. Takes effect at once.
    pub fn set_relay(&self, address: Option<String>) -> Result<(), String> {
        let relay = address.map(|a| parse_relay(&a)).transpose()?;
        let mut settings = load_settings(&self.dir);
        settings.relay = relay.as_ref().map(|r| r.to_string());
        self.save_settings(&settings)?;
        if let Some(p2p) = self.p2p() { p2p.set_relay(relay); }
        Ok(())
    }

    fn password(&self) -> Option<Arc<JoinPassword>> {
        self.password.read().unwrap().clone()
    }

    pub fn join_password(&self) -> Option<String> {
        self.password().as_deref().map(|p| p.text().to_string())
    }

    /// Sets the password a node needs to join us, or lets everyone in. Takes effect at
    /// once, also for nodes that are connected now.
    pub fn set_join_password(&self, password: Option<&str>) -> Result<(), String> {
        let path = self.dir.join(PASSWORD_FILE);
        let password = password.map(JoinPassword::new).transpose()?;
        match &password {
            Some(p) => p.save(&path, &self.secret)?,
            None if path.exists() => fs::remove_file(&path).map_err(|e| format!("Cannot remove the join password: {}", e))?,
            None => {}
        }
        *self.password.write().unwrap() = password.map(Arc::new);
        *self.password_problem.lock().unwrap() = None;
        // Whoever we used until now may not be in the same network any more.
        self.table.lock().unwrap().recheck_all();
        self.save_table();
        Ok(())
    }

    /// A node we lost because of the join password, and what is wrong. That stays until we
    /// reach it again, although the node itself is soon dropped from the list.
    pub fn password_problem(&self) -> Option<(String, String)> {
        self.password_problem.lock().unwrap().clone()
    }

    fn save_settings(&self, settings: &Settings) -> Result<(), String> {
        let data = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
        fs::write(self.dir.join("settings.json"), data).map_err(|e| format!("Failed to save settings: {}", e))
    }

    fn maintenance_loop(self: Arc<Self>) {
        let mut elapsed = 0u64;
        loop {
            thread::sleep(Duration::from_secs(1));
            if self.is_shut_down() { return; }
            elapsed += 1;
            if elapsed >= GOSSIP_INTERVAL_SECS {
                elapsed = 0;
                self.store.lock().unwrap().purge_expired();
                self.gossip_once();
                self.save_table();
            }
        }
    }

    pub fn save_table(&self) {
        let table = self.table.lock().unwrap();
        let _ = table.save(&self.dir.join("nodes.json"));
    }

    pub fn saved_bootstrap(&self) -> Option<String> {
        self.table.lock().unwrap().bootstrap.clone()
    }

    pub fn set_bootstrap(&self, b: Option<String>) {
        self.table.lock().unwrap().bootstrap = b;
        self.save_table();
    }

    pub fn advertised_addr(&self) -> Option<String> {
        self.advertised_addr.lock().unwrap().clone()
    }

    /// Takes effect at once: peers hear about it on the next gossip round.
    pub fn set_advertised_addr(&self, addr: Option<String>) -> Result<(), String> {
        let addr = addr.map(|a| a.trim().to_string());
        if let Some(a) = &addr {
            parse_advertised(a, self.port)?;
        }
        let mut settings = load_settings(&self.dir);
        settings.advertised_addr = addr.clone();
        self.save_settings(&settings)?;
        *self.advertised_addr.lock().unwrap() = addr;
        Ok(())
    }

    /// Every node we know of, including those we have only heard of.
    pub fn known_nodes(&self) -> Vec<NodeEntry> { self.table.lock().unwrap().entries() }
    /// How many nodes we use.
    pub fn node_count(&self) -> usize { self.table.lock().unwrap().count() }
    pub fn ranked(&self, position: &str) -> Vec<Holder> { self.table.lock().unwrap().ranked(position) }

    /// Connects to a known node to store or fetch fragments. It must prove it owns the
    /// key we know it by.
    ///
    /// We use throwaway identities for our side. Proving who we are would tell the nodes
    /// that hold fragments which key stores or collects them.
    fn connect_to(&self, e: &NodeEntry) -> Result<Channel, String> {
        self.connect_from(|p2p| &p2p.away, e)
    }

    /// The keys of the nodes that pass our connections along.
    pub fn middles(&self) -> Vec<String> { self.middles.lock().unwrap().clone() }

    fn keep_middle(&self, key: &str) {
        let mut middles = self.middles.lock().unwrap();
        if !middles.iter().any(|k| k == key) { middles.push(key.to_string()); }
    }

    fn drop_middle(&self, key: &str) {
        self.middles.lock().unwrap().retain(|k| k != key);
    }

    /// The same, through `middle`. It learns where we connect to, but not what for.
    fn connect_through(&self, middle: &NodeEntry, e: &NodeEntry) -> Result<Channel, Refusal> {
        let mut channel = self.connect_to(middle).map_err(|_| Refusal::Offline)?;
        let asked = write_frame(&mut channel, &Message::Forward { to: e.public_key.clone() }, &[])
            .and_then(|_| read_frame(&mut channel));
        match asked {
            Ok((Message::Ack, _)) => Channel::connect(channel, &KeyPair::generate().secret, Some(&e.public_key), self.password().as_deref())
                .map_err(Refusal::Unreachable),
            Ok((Message::Error { message }, _)) => Err(Refusal::Unreachable(message)),
            Ok((Message::Busy, _)) => Err(Refusal::Busy),
            _ => Err(Refusal::NoMiddle),
        }
    }

    /// Opens a connection for somebody else, but only to a node that we use ourselves.
    /// Otherwise anyone could reach any address on the internet, or in our home, through us.
    ///
    /// It comes from our lasting identity. The one that stores fragments must stay unknown.
    fn open_for_other(&self, key: &str) -> Result<Box<dyn Wire>, String> {
        let unreachable = || "No other node can reach it right now".to_string();
        let e = self.table.lock().unwrap().get(&key.to_lowercase()).filter(|e| e.checked && e.failures == 0).ok_or_else(unreachable)?;
        let mut stream: Box<dyn Wire> = match self.p2p().and_then(|p2p| p2p.home.open(&self.p2p_to(&e)).ok()) {
            Some(stream) => Box::new(stream),
            None if e.has_direct_address() => Box::new(dial_node(&e).map_err(|_| unreachable())?),
            None => return Err(unreachable()),
        };
        // An older version would not understand it, but does not pass anything along either.
        if e.version != Some(0) { mark_passed_along(&mut *stream)?; }
        Ok(stream)
    }

    /// Connects to a node that has introduced itself, to see if it is where it says.
    /// Returns where the connection really went.
    ///
    /// It knows who is asking. So this must not come from the identity that stores
    /// fragments, or the node could tell from then on which fragments are ours.
    fn reach(&self, e: &NodeEntry) -> Result<Option<IpAddr>, String> {
        self.connect_from(|p2p| &p2p.home, e).map(|channel| channel.remote_ip())
    }

    fn connect_from(&self, endpoint: impl Fn(&P2p) -> &Endpoint, e: &NodeEntry) -> Result<Channel, String> {
        let secret = KeyPair::generate().secret;
        if let Some(p2p) = self.p2p().filter(|_| !e.p2p.is_empty()) {
            let opened = endpoint(p2p).open(&self.p2p_to(e))
                .and_then(|s| Channel::connect(s, &secret, Some(&e.public_key), self.password().as_deref()));
            if opened.is_ok() || !e.has_direct_address() { return opened; }
        }
        self.connect_directly(e, &secret)
    }

    fn connect_directly(&self, e: &NodeEntry, secret: &SecretKey) -> Result<Channel, String> {
        if !e.has_direct_address() {
            return Err("Could not connect through libp2p, and no other address is known".to_string());
        }
        Channel::connect(dial_node(e)?, secret, Some(&e.public_key), self.password().as_deref())
    }

    /// Introduces this node to the one at `host:port`. With `expected`, that node must
    /// prove it owns that key. Returns the key it proved.
    pub fn announce_to(&self, host: &str, port: u16, expected: Option<&str>) -> Result<String, String> {
        self.announce_over_tcp(dial(host, port, 3)?, host, port, expected)
    }

    fn announce_over_tcp(&self, stream: TcpStream, host: &str, port: u16, expected: Option<&str>) -> Result<String, String> {
        let channel = Channel::connect(stream, &self.secret, expected, self.password().as_deref())?;
        self.announce(channel, Some((host.to_string(), port)), &[])
    }

    /// The same, at a libp2p address.
    pub fn announce_over_p2p(&self, addresses: &[String], expected: Option<&str>) -> Result<String, String> {
        let p2p = self.p2p().ok_or("libp2p is not running")?;
        let channel = Channel::connect(p2p.home.open(addresses)?, &self.secret, expected, self.password().as_deref())?;
        self.announce(channel, None, addresses)
    }

    fn announce_to_known(&self, e: &NodeEntry) -> Result<String, String> {
        let key = Some(e.public_key.as_str());
        let over_tcp = || self.announce_over_tcp(dial_node(e)?, &e.ip, e.port, key);
        if self.p2p().is_none() || e.p2p.is_empty() {
            return over_tcp();
        }
        match self.announce_over_p2p(&self.p2p_to(e), key) {
            Err(first) if e.has_direct_address() => over_tcp()
                .map_err(|second| if is_password_problem(&first) { first } else { second }),
            announced => announced,
        }
    }

    /// `seen` is the TCP address the connection was made to, or else `seen_p2p` the libp2p ones.
    fn announce(&self, mut channel: Channel, seen: Option<(String, u16)>, seen_p2p: &[String]) -> Result<String, String> {
        let peer_key = channel.remote_key().to_string();
        if peer_key == self.my_hex {
            return Err("That address is this node itself".to_string());
        }
        write_frame(
            &mut channel,
            &Message::Announce {
                port: self.port, advertised_addr: self.advertised_addr(), p2p: self.p2p_addresses(), version: VERSION,
            },
            &[]
        )?;
        let (reply, _) = read_frame(&mut channel)?;
        match reply {
            Message::Welcome { peers, advertised_addr, p2p, version } => {
                let from = channel.origin();
                let via_host = seen.as_ref().map(|(host, _)| host.clone()).unwrap_or_default();
                let port = seen.as_ref().map(|(_, port)| *port).unwrap_or(0);
                let p2p = if p2p.is_empty() { seen_p2p.to_vec() } else { p2p };
                let e = self.stated_entry(&peer_key, advertised_addr, port, seen.clone(), p2p, &from).with_version(version);
                let just_used = seen.is_some_and(|(host, port)| host == e.ip && port == e.port)
                    || e.p2p.iter().any(|a| seen_p2p.contains(a));
                let listed = if just_used {
                    self.table.lock().unwrap().upsert_direct(e.reached_at(from.ip))
                } else {
                    self.admit(e, from.ip)
                };
                if !listed {
                    return Err("The node could not be added to the node list".to_string());
                }
                self.table.lock().unwrap().merge_wire_peers(peers, &via_host, from.distance());
                Ok(peer_key)
            }
            Message::Error { message } => Err(message),
            _ => Err("Unexpected reply".to_string()),
        }
    }

    /// Where to reach a peer that has just proven its key.
    ///
    /// Its own word about its addresses counts. Otherwise all we have is the address this
    /// connection used, which may belong to somebody relaying it, so that never replaces
    /// an address where the peer still answers. `port` completes an advertised address
    /// that has none. An address that only makes sense where the peer is does not count.
    fn stated_entry(
        &self, key: &str, advertised: Option<String>, port: u16, seen: Option<(String, u16)>, p2p: Vec<String>, from: &Origin,
    ) -> NodeEntry {
        let mut told_from = from.distance();
        let stated = advertised
            .and_then(|a| parse_advertised(&a, port).ok())
            .filter(|(host, _)| host.parse().map_or(true, |ip| distance(ip) >= told_from));
        let direct = stated.or_else(|| {
            let known = self.table.lock().unwrap().get(key).filter(|e| e.has_direct_address());
            let kept = match (known, &seen) {
                (Some(e), Some(seen)) if (e.ip.as_str(), e.port) != (seen.0.as_str(), seen.1)
                    && self.connect_directly(&e, &KeyPair::generate().secret).is_ok() => e,
                (Some(e), None) => e,
                _ => return seen,
            };
            // We have reached it there, or else it still matters who told us.
            told_from = if kept.checked { told_from.min(kept.told_from) } else { told_from.max(kept.told_from) };
            Some((kept.ip, kept.port))
        });
        let (host, port) = direct.unwrap_or_default();
        NodeEntry::new(key.to_string(), host, port).with_p2p(p2p).told_by(told_from)
    }

    /// Whether it is listed at these addresses, and works or did not a moment ago. Then the
    /// next gossip round tries it again.
    fn is_settled(&self, e: &NodeEntry) -> bool {
        let mut table = self.table.lock().unwrap();
        let Some(known) = table.get(&e.public_key).filter(|k| k.same_addresses(e)) else { return false };
        table.set_version(&e.public_key, e.version);
        if known.checked { known.failures == 0 } else { known.failures > 0 }
    }

    /// Lists a peer that has proven its key from `from`. Keys cost nothing, so it only
    /// counts once we have reached it at the address it gave.
    fn admit(&self, e: NodeEntry, from: Option<IpAddr>) -> bool {
        if self.is_settled(&e) { return true; }
        if !self.begin_check(from) { return self.table.lock().unwrap().upsert_unchecked(e, from, false); }
        self.check(e, from)
    }

    /// The same, without keeping the peer waiting. How long it takes would tell it what is
    /// at the addresses it gave.
    fn admit_later(self: &Arc<Self>, e: NodeEntry, from: Option<IpAddr>) {
        if self.is_settled(&e) { return; }
        self.table.lock().unwrap().upsert_unchecked(e.clone(), from, false);
        if !self.begin_check(from) { return; }
        let node = Arc::clone(self);
        if thread::Builder::new().spawn(move || node.check(e, from)).is_err() { self.end_check(from); }
    }

    fn check(&self, e: NodeEntry, from: Option<IpAddr>) -> bool {
        let reached = self.reach(&e);
        self.end_check(from);
        let mut table = self.table.lock().unwrap();
        match reached {
            Ok(ip) => table.upsert_direct(e.reached_at(ip)),
            Err(_) => table.upsert_unchecked(e, from, true),
        }
    }

    fn begin_check(&self, from: Option<IpAddr>) -> bool {
        let network = network_of(from);
        let mut checks = self.checks.lock().unwrap();
        let free = checks.len() < MAX_CHECKS && checks.iter().filter(|n| **n == network).count() < MAX_CHECKS_PER_NETWORK;
        if free { checks.push(network); }
        free
    }

    fn end_check(&self, from: Option<IpAddr>) {
        let network = network_of(from);
        let mut checks = self.checks.lock().unwrap();
        if let Some(i) = checks.iter().position(|n| *n == network) { checks.swap_remove(i); }
    }

    /// `bootstrap` is `host:port`, or a libp2p address.
    pub fn join(&self, bootstrap: &str) -> Result<usize, String> {
        let bootstrap = bootstrap.trim();
        let joined = if bootstrap.starts_with('/') {
            self.announce_over_p2p(&[bootstrap.to_string()], None)?
        } else {
            let (host, port) = parse_addr(bootstrap)?;
            self.announce_to(&host, port, None)?
        };
        self.set_bootstrap(Some(bootstrap.to_string()));

        self.contact_next(Some(&joined));
        self.save_table();
        Ok(self.node_count())
    }

    pub fn gossip_once(&self) {
        self.contact_next(None);
    }

    /// Announces us to the nodes whose turn it is, all at once, so that a few that do not
    /// answer cannot hold up the rest.
    fn contact_next(&self, except: Option<&str>) {
        let mut entries = Vec::new();
        for checked in [true, false] {
            entries.extend(self.table.lock().unwrap().next_in_turn(checked, MAX_GOSSIP_PER_ROUND));
        }
        thread::scope(|threads| {
            for e in entries.iter().filter(|e| Some(e.public_key.as_str()) != except) {
                threads.spawn(|| {
                    let announced = self.announce_to_known(e);
                    if announced.is_err() {
                        self.table.lock().unwrap().mark_failed(&e.public_key);
                    }
                    let mut problem = self.password_problem.lock().unwrap();
                    match announced {
                        Ok(_) if problem.as_ref().is_some_and(|(key, _)| *key == e.public_key) => *problem = None,
                        Err(error) if is_password_problem(&error) => *problem = Some((e.public_key.clone(), error)),
                        _ => {}
                    }
                });
            }
        });
    }

    /// `peer_ip` is unknown if the connection came through libp2p. `from` is then where that
    /// connection came from.
    /// `peer_key` is the key the other side proved, which is a throwaway one for storage requests.
    fn handle(self: &Arc<Self>, msg: Message, body: Vec<u8>, peer_ip: Option<IpAddr>, from: &Origin, peer_key: &str) -> (Message, Vec<u8>) {
        let err = |m: &str| (Message::Error { message: m.to_string() }, Vec::new());
        match msg {
            Message::Announce { port, advertised_addr, p2p, version } => {
                let seen = peer_ip.map(|ip| (ip.to_string(), port));
                let e = self.stated_entry(peer_key, advertised_addr, port, seen, p2p, from).with_version(version);
                if !self.table.lock().unwrap().acceptable(&e) {
                    return err("Invalid announce");
                }
                // Even without room for it here, it is welcome to use the network.
                if names_others(&e, from) {
                    self.admit_later(e, from.ip);
                } else {
                    self.admit(e, from.ip);
                }
                let peers = self.table.lock().unwrap().wire_entries(peer_key);
                (Message::Welcome { 
                    peers,
                    advertised_addr: self.advertised_addr(),
                    p2p: self.p2p_addresses(),
                    version: VERSION,
                }, Vec::new())
            }
            Message::Put { position, version, expires_at, token_hash } => {
                let now = now_secs();
                if expires_at <= now {
                    return err("Fragment already expired");
                }
                if version != FRAGMENT_VERSION {
                    return err("Unsupported fragment version");
                }
                let frag = Fragment {
                    version,
                    expires_at: expires_at.min(now + MAX_TTL_SECS),
                    token_hash,
                    data: body,
                };
                match self.store.lock().unwrap().put(&position, &frag) {
                    Ok(()) => (Message::Ack, Vec::new()),
                    Err(e) => err(&e),
                }
            }
            Message::Get { position } => match self.store.lock().unwrap().get(&position) {
                Some(f) => (Message::Found { version: f.version, expires_at: f.expires_at }, f.data),
                None => (Message::NotFound, Vec::new()),
            },
            Message::Delete { position, token } => {
                match self.store.lock().unwrap().delete(&position, &token) {
                    Ok(()) => (Message::Ack, Vec::new()),
                    Err(e) => err(&e),
                }
            }
            _ => err("Unexpected message"),
        }
    }

    pub fn put_at(&self, pool: &mut Pool, holder: &Holder, position: &str, frag: &Fragment) -> Result<(), String> {
        match holder {
            Holder::Local => self.store.lock().unwrap().put(position, frag),
            Holder::Remote(e) => {
                let msg = Message::Put {
                    position: position.to_string(),
                    version: frag.version,
                    expires_at: frag.expires_at,
                    token_hash: frag.token_hash,
                };
                match pool.request(self, e, &msg, &frag.data)? {
                    (Message::Ack, _) => {
                        pool.holding.insert(e.public_key.clone());
                        Ok(())
                    }
                    (Message::Error { message }, _) => Err(message),
                    _ => Err("Unexpected reply".to_string()),
                }
            }
        }
    }

    pub fn get_at(&self, pool: &mut Pool, holder: &Holder, position: &str) -> Result<Option<Fragment>, String> {
        match holder {
            Holder::Local => Ok(self.store.lock().unwrap().get(position)),
            Holder::Remote(e) => {
                let msg = Message::Get { position: position.to_string() };
                match pool.request(self, e, &msg, &[])? {
                    (Message::Found { version, expires_at }, data) => {
                        pool.holding.insert(e.public_key.clone());
                        Ok(Some(Fragment { version, expires_at, token_hash: [0u8; 32], data }))
                    }
                    (Message::NotFound, _) => Ok(None),
                    (Message::Error { message }, _) => Err(message),
                    _ => Err("Unexpected reply".to_string()),
                }
            }
        }
    }

    pub fn delete_at(&self, pool: &mut Pool, holder: &Holder, position: &str, token: &[u8; 32]) -> Result<(), String> {
        match holder {
            Holder::Local => self.store.lock().unwrap().delete(position, token),
            Holder::Remote(e) => {
                match pool.request(self, e, &Message::Delete { position: position.to_string(), token: *token }, &[])? {
                    (Message::Ack, _) => Ok(()),
                    (Message::Error { message }, _) => Err(message),
                    _ => Err("Unexpected reply".to_string()),
                }
            }
        }
    }

    pub fn store_free_bytes(&self) -> u64 { self.store.lock().unwrap().free_bytes() }
    
    pub fn set_store_limit(&self, bytes: u64) {
        self.store.lock().unwrap().set_max_bytes(bytes);
        let mut settings = load_settings(&self.dir);
        settings.store_limit_bytes = Some(bytes);
        let _ = self.save_settings(&settings);
    }

    pub fn store_limit_bytes(&self) -> u64 { self.store.lock().unwrap().max_bytes() }
    
    pub fn status_line(&self) -> (usize, u64, usize, u64) {
        let store = self.store.lock().unwrap();
        let nodes = self.table.lock().unwrap().count();
        (store.count(), store.bytes(), nodes, now_secs() - self.started)
    }
}

fn handle_connection(node: Arc<Node>, mut stream: impl Wire + 'static, peer_ip: Option<IpAddr>, place: Place, handshake: Place) {
    stream.set_timeouts((Some(Duration::from_secs(300)), Some(Duration::from_secs(60))));
    let password = node.password();
    let mut channel = match Channel::accept(stream, &node.secret, password.as_deref()) {
        Ok(c) => c,
        Err(_) => return,
    };
    drop(handshake);
    let peer_key = channel.remote_key().to_string();
    let from = channel.origin();

    loop {
        let (msg, body) = match read_frame(&mut channel) {
            Ok(v) => v,
            Err(_) => break,
        };
        // It got in under a password that no longer counts.
        let still_in = || password.as_ref().map(Arc::as_ptr) == node.password().as_ref().map(Arc::as_ptr);
        if !still_in() || !place.in_use() { break; }
        if let Message::Forward { to } = &msg {
            let refuse = |message: String| Message::Error { message };
            let opened = if channel.passed_along() {
                Err(refuse("A connection is only passed along once".to_string()))
            } else {
                node.forwards.take(&from, channel.stopper()).ok_or(Message::Busy)
                    .and_then(|forward| Ok((node.open_for_other(to).map_err(refuse)?, forward)))
            };
            match opened {
                Ok((mut other, forward)) => {
                    if write_frame(&mut channel, &Message::Ack, &[]).is_err() { break; }
                    other.set_timeouts(channel.timeouts());
                    let _ = pipe(Box::new(channel), other, || still_in() && place.in_use() && forward.in_use());
                    break;
                }
                Err(reply) => {
                    if write_frame(&mut channel, &reply, &[]).is_err() { break; }
                    continue;
                }
            }
        }
        let (reply, reply_body) = node.handle(msg, body, peer_ip, &from, &peer_key);
        if write_frame(&mut channel, &reply, &reply_body).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_closes_what_it_does_not_use() {
        let dir = std::env::temp_dir().join(format!("amny_pool_{}", std::process::id()));
        let nodes: Vec<Arc<Node>> = (0..20).map(|i| Node::start(&KeyPair::generate(), 0, dir.join(i.to_string())).unwrap()).collect();
        let entry = |n: &Node| NodeEntry::new(n.my_hex.clone(), "127.0.0.1".into(), n.port);
        for a in &nodes {
            for b in nodes.iter().filter(|b| b.my_hex != a.my_hex) { a.table.lock().unwrap().upsert_direct(entry(b)); }
        }
        let (me, mut pool, get) = (&nodes[0], Pool::new(), Message::Get { position: "00".repeat(32) });
        let ask = |pool: &mut Pool, i: usize| pool.request(me, &entry(&nodes[i]), &get, &[]).unwrap();
        ask(&mut pool, 1);
        ask(&mut pool, 2);
        assert_eq!(pool.conns.len(), 2);
        pool.conns.get_mut(&nodes[1].my_hex).unwrap().used = Instant::now().checked_sub(KEEP_OPEN).unwrap();
        ask(&mut pool, 2);
        assert_eq!(pool.conns.keys().collect::<Vec<_>>(), [&nodes[2].my_hex]);
        assert!(KEEP_OPEN + Duration::from_secs(5) < FORWARD_IDLE, "before the node in between does");
        ask(&mut pool, 1);
        for i in 1..nodes.len() { ask(&mut pool, i); }
        assert_eq!(pool.conns.len(), MAX_OPEN);
        assert!(!pool.conns.contains_key(&nodes[1].my_hex) && pool.conns.contains_key(&nodes[nodes.len() - 1].my_hex));
        assert!(pool.doubts.is_empty(), "that was nobody's fault");
        nodes.iter().for_each(|n| n.shutdown());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn busy_nodes_are_only_believed_for_a_while() {
        let dir = std::env::temp_dir().join(format!("amny_busy_{}", std::process::id()));
        let nodes: Vec<Arc<Node>> = (0..7).map(|i| Node::start(&KeyPair::generate(), 0, dir.join(i.to_string())).unwrap()).collect();
        let entry = |n: &Node| NodeEntry::new(n.my_hex.clone(), "127.0.0.1".into(), n.port);
        for a in &nodes {
            for b in nodes.iter().filter(|b| b.my_hex != a.my_hex) { a.table.lock().unwrap().upsert_direct(entry(b)); }
        }
        // Somebody at our address already has all the places.
        let from = Origin { ip: Some("127.0.0.1".parse().unwrap()), relayed: None };
        let _held: Vec<Place> = nodes.iter()
            .flat_map(|n| (0..MAX_FORWARDS).map(|_| n.forwards.take(&from, Arc::new(|| ())).unwrap())).collect();
        let (me, holder, mut pool) = (&nodes[0], entry(&nodes[6]), Pool::new());
        for (waited, asked, doubted) in [(0, 3, 0), (1, 3, 0), (5, 3, 3), (6, 5, 5)] {
            pool.waited = Duration::from_secs(waited);
            assert!(matches!(pool.connect_once(me, &holder), Err(Missed::Busy)));
            assert_eq!((pool.asked.len(), pool.doubts.len()), (asked, doubted), "after {waited} seconds");
        }
        assert!(pool.direct.is_empty());
        nodes.iter().for_each(|n| n.shutdown());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_receivers_nodes_are_the_last_to_store_anything() {
        let dir = std::env::temp_dir().join(format!("amny_order_{}", std::process::id()));
        let node = Node::start(&KeyPair::generate(), 0, dir.clone()).unwrap();
        let keys: Vec<String> = (1..=6).map(|n| format!("{n:064x}")).collect();
        let entry = |key: &String| NodeEntry::new(key.clone(), "127.0.0.1".into(), 1);
        let order = |pool: &mut Pool, known: usize| -> Vec<usize> {
            let holders = keys[..known].iter().map(|k| Holder::Remote(entry(k))).collect();
            let place = |h: Holder| match h { Holder::Remote(e) => keys.iter().position(|k| *k == e.public_key).unwrap(), Holder::Local => unreachable!() };
            pool.middles_last(&node, holders).into_iter().map(place).collect()
        };
        for (known, last) in [(3, None), (4, Some(vec![0])), (5, Some(vec![1, 0])), (6, Some(vec![1, 0]))] {
            for key in &keys[..known] { node.table.lock().unwrap().upsert_direct(entry(key)); }
            let mut pool = Pool::for_sending(keys[..2].to_vec());
            pool.asked = keys[2..].iter().cloned().collect(); // things went wrong, so we asked everybody else
            let order = order(&mut pool, known);
            match last {
                Some(last) => assert_eq!(order[known - last.len()..], last, "{known} others: {order:?}"),
                None => assert_eq!(order, [1, 0, 2], "too few to spare any, so at least ours should not"),
            }
        }
        node.shutdown();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn deleting_leaves_out_the_receivers_nodes_only_if_it_has_to() {
        let dir = std::env::temp_dir().join(format!("amny_delete_{}", std::process::id()));
        let node = Node::start(&KeyPair::generate(), 0, dir.clone()).unwrap();
        let keys: Vec<String> = (1..=5).map(|n| format!("{n:064x}")).collect();
        let entry = |key: &String| NodeEntry::new(key.clone(), "127.0.0.1".into(), 1);
        let asked = |pool: &Pool| -> Vec<bool> { keys[..3].iter().map(|k| pool.should_delete_at(&node, &Holder::Remote(entry(k)))).collect() };
        for (known, expected) in [
            (3, [true, true, true]),  // both may hold something
            (4, [false, true, true]), // only the second may, so nobody could pass us along to the first
            (5, [true, true, true]),  // the sender may have known fewer nodes than we do
        ] {
            for key in &keys[..known] { node.table.lock().unwrap().upsert_direct(entry(key)); }
            let mut pool = Pool::for_collecting(keys[..2].to_vec());
            assert_eq!(asked(&pool), expected, "{known} others");
            assert!(pool.should_delete_at(&node, &Holder::Local));
            pool.holding.insert(keys[0].clone());
            assert!(asked(&pool)[0], "it does hold something");
        }
        node.shutdown();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_node_that_cannot_pass_us_along_is_not_asked() {
        let dir = std::env::temp_dir().join(format!("amny_older_{}", std::process::id()));
        let node = Node::start(&KeyPair::generate(), 0, dir.clone()).unwrap();
        for (n, version) in [(1, Some(0)), (2, Some(1)), (3, None)] {
            let mut e = NodeEntry::new(format!("{n:064x}"), "127.0.0.1".into(), 1);
            e.version = version;
            node.table.lock().unwrap().upsert_direct(e);
        }
        let mut asked: Vec<Option<u32>> = Pool::new().middles(&node, None).into_iter().map(|e| e.version).collect();
        asked.sort();
        assert_eq!(asked, [None, Some(1)]);
        node.shutdown();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn whoever_names_another_address_than_its_own_does_not_see_what_we_find() {
        let id = "12D3KooWCphi1gMPpvXwhvnckrUkhuH45cPekrEAk3qjZb17JYn7";
        let test = |from: &str, relayed: bool, ip: &str, p2p: &[&str]| {
            let from = Origin { ip: Some(from.parse().unwrap()), relayed: relayed.then(|| id.to_string()) };
            let port = if ip.is_empty() { 0 } else { 7777 };
            let p2p = p2p.iter().map(|ip| format!("/ip4/{ip}/tcp/1/p2p/{id}")).collect();
            names_others(&NodeEntry::new("ab".repeat(32), ip.into(), port).with_p2p(p2p).told_by(from.distance()), &from)
        };
        // Itself, or from this machine.
        assert!(!test("8.8.8.8", false, "8.8.8.8", &["8.8.8.8", "9.9.9.9"]));
        assert!(!test("192.168.1.5", false, "192.168.1.5", &["192.168.1.5"]));
        assert!(!test("127.0.0.1", false, "localhost", &["192.168.1.5"]));
        assert!(!test("5.5.5.5", true, "", &["5.5.5.5"]));
        // Somebody else, or a name that could lead anywhere.
        assert!(test("8.8.8.8", false, "9.9.9.9", &[]));
        assert!(test("8.8.8.8", false, "example.com", &[]));
        assert!(test("192.168.1.5", false, "192.168.1.1", &[]));
        // In our home, seen from outside.
        assert!(test("8.8.8.8", false, "8.8.8.8", &["8.8.8.8", "192.168.1.1"]));
        assert!(test("192.168.1.9", true, "", &["192.168.1.1"]));
    }
}
