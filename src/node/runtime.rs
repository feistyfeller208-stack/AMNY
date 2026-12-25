use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::box_::SecretKey;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::Duration;

use crate::crypto::keys::KeyPair;
use crate::henzi::fragment::{is_valid_position, now_secs, Fragment, FRAGMENT_VERSION};
use crate::network::channel::{is_password_problem, Channel, Wire};
use crate::network::nodes::{network_of, Holder, NodeEntry, NodeTable};
use crate::network::p2p::{parse_relay, Endpoint, P2p};
use crate::network::password::JoinPassword;
use crate::network::protocol::{read_frame, write_frame, Message};

pub const DEFAULT_PORT: u16 = 7777;
pub const DEFAULT_MAX_STORE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;
const GOSSIP_INTERVAL_SECS: u64 = 15;
const MAX_GOSSIP_PER_ROUND: usize = 16;
/// How many nodes that announce themselves are tried at once. The others wait their turn.
const MAX_CHECKS: usize = 32;
const MAX_CHECKS_PER_NETWORK: usize = 4;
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
            
            if version != FRAGMENT_VERSION || expires > now_secs() + MAX_TTL_SECS {
                let _ = fs::remove_file(&path);
                continue;
            }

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
        if let Ok(mut f) = fs::File::open(self.path_for(position)) {
            if f.read_exact(&mut head).is_ok() {
                stored_hash.copy_from_slice(&head[9..41]);
                
                let version = head[0];
                let expires = u64::from_be_bytes(head[1..9].try_into().unwrap());
                if version != FRAGMENT_VERSION || expires > now_secs() + MAX_TTL_SECS {
                    let _ = fs::remove_file(self.path_for(position));
                    self.forget(position);
                    return Ok(());
                }
            } else {
                let _ = fs::remove_file(self.path_for(position));
                self.forget(position);
                return Ok(());
            }
        } else {
            self.forget(position);
            return Ok(());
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
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("Cannot resolve '{}'", host))?
        .next()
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

pub struct Pool {
    conns: HashMap<String, Channel>,
    dead: HashSet<String>,
}

impl Pool {
    pub fn new() -> Self {
        Pool { conns: HashMap::new(), dead: HashSet::new() }
    }

    /// The keys of the nodes that did not answer.
    pub fn unreachable(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.dead.iter().cloned().collect();
        keys.sort();
        keys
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
        let mut last_err = "Request failed".to_string();
        for _ in 0..2 {
            if !self.conns.contains_key(&key) {
                match node.connect_to(e) {
                    Ok(c) => { self.conns.insert(key.clone(), c); }
                    Err(err) => {
                        self.dead.insert(key);
                        return Err(err);
                    }
                }
            }
            let channel = self.conns.get_mut(&key).unwrap();
            match write_frame(channel, msg, body).and_then(|_| read_frame(channel)) {
                Ok(r) => return Ok(r),
                Err(err) => {
                    self.conns.remove(&key);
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
            password: RwLock::new(password.map(Arc::new)),
            password_problem: Mutex::new(None),
            shutdown: AtomicBool::new(false),
        });

        let accept = Arc::clone(&node);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if accept.is_shut_down() { break; }
                if let Ok(stream) = stream {
                    let n = Arc::clone(&accept);
                    thread::spawn(move || {
                        stream.set_nodelay(true).ok();
                        let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
                        handle_connection(n, stream, peer_ip)
                    });
                }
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
            if let Some(node) = node.upgrade() {
                thread::spawn(move || handle_connection(node, stream, None));
            }
        })?;
        self.p2p.set(p2p).map_err(|_| "libp2p is already running".to_string())
    }

    pub fn p2p(&self) -> Option<&P2p> { self.p2p.get() }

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
            let opened = endpoint(p2p).open(&e.p2p)
                .and_then(|s| Channel::connect(s, &secret, Some(&e.public_key), self.password().as_deref()));
            if opened.is_ok() || !e.has_direct_address() { return opened; }
        }
        self.connect_directly(e, &secret)
    }

    fn connect_directly(&self, e: &NodeEntry, secret: &SecretKey) -> Result<Channel, String> {
        if !e.has_direct_address() {
            return Err("Could not connect through libp2p, and no other address is known".to_string());
        }
        Channel::connect(dial(&e.ip, e.port, 3)?, secret, Some(&e.public_key), self.password().as_deref())
    }

    /// Introduces this node to the one at `host:port`. With `expected`, that node must
    /// prove it owns that key. Returns the key it proved.
    pub fn announce_to(&self, host: &str, port: u16, expected: Option<&str>) -> Result<String, String> {
        let channel = Channel::connect(dial(host, port, 3)?, &self.secret, expected, self.password().as_deref())?;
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
        if self.p2p().is_none() || e.p2p.is_empty() {
            return self.announce_to(&e.ip, e.port, key);
        }
        match self.announce_over_p2p(&e.p2p, key) {
            Err(first) if e.has_direct_address() => self.announce_to(&e.ip, e.port, key)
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
            &Message::Announce { port: self.port, advertised_addr: self.advertised_addr(), p2p: self.p2p_addresses() },
            &[]
        )?;
        let (reply, _) = read_frame(&mut channel)?;
        match reply {
            Message::Welcome { peers, advertised_addr, p2p } => {
                let via_host = seen.as_ref().map(|(host, _)| host.clone()).unwrap_or_default();
                let port = seen.as_ref().map(|(_, port)| *port).unwrap_or(0);
                let p2p = if p2p.is_empty() { seen_p2p.to_vec() } else { p2p };
                let e = self.stated_entry(&peer_key, advertised_addr, port, seen.clone(), p2p);
                let just_used = seen.is_some_and(|(host, port)| host == e.ip && port == e.port)
                    || e.p2p.iter().any(|a| seen_p2p.contains(a));
                let listed = if just_used {
                    self.table.lock().unwrap().upsert_direct(e.reached_at(channel.remote_ip()))
                } else {
                    self.admit(e, channel.remote_ip())
                };
                if !listed {
                    return Err("The node could not be added to the node list".to_string());
                }
                self.table.lock().unwrap().merge_wire_peers(peers, &via_host);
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
    /// that has none.
    fn stated_entry(&self, key: &str, advertised: Option<String>, port: u16, seen: Option<(String, u16)>, p2p: Vec<String>) -> NodeEntry {
        let stated = advertised.and_then(|a| parse_advertised(&a, port).ok());
        let direct = stated.or_else(|| {
            let known = self.table.lock().unwrap().get(key).filter(|e| e.has_direct_address());
            match (known, seen) {
                (Some(e), Some(seen)) if (e.ip.as_str(), e.port) != (seen.0.as_str(), seen.1)
                    && self.connect_directly(&e, &KeyPair::generate().secret).is_ok() => Some((e.ip, e.port)),
                (Some(e), None) => Some((e.ip, e.port)),
                (_, seen) => seen,
            }
        });
        let (host, port) = direct.unwrap_or_default();
        NodeEntry::new(key.to_string(), host, port).with_p2p(p2p)
    }

    /// Lists a peer that has proven its key from `from`. Keys cost nothing, so it only
    /// counts once we have reached it at the address it gave.
    fn admit(&self, e: NodeEntry, from: Option<IpAddr>) -> bool {
        let known = self.table.lock().unwrap().get(&e.public_key).filter(|k| k.same_addresses(&e));
        // It works, or it did not a moment ago. Then the next gossip round tries it again.
        if known.is_some_and(|k| if k.checked { k.failures == 0 } else { k.failures > 0 }) {
            return true;
        }
        let may_try = self.begin_check(from);
        let mut reached = None;
        if may_try {
            reached = self.reach(&e).ok();
            self.end_check(from);
        }

        let mut table = self.table.lock().unwrap();
        match reached {
            Some(ip) => table.upsert_direct(e.reached_at(ip)),
            None => table.upsert_unchecked(e, from, may_try),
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
    fn handle(&self, msg: Message, body: Vec<u8>, peer_ip: Option<IpAddr>, from: Option<IpAddr>, peer_key: &str) -> (Message, Vec<u8>) {
        let err = |m: &str| (Message::Error { message: m.to_string() }, Vec::new());
        match msg {
            Message::Announce { port, advertised_addr, p2p } => {
                let seen = peer_ip.map(|ip| (ip.to_string(), port));
                let e = self.stated_entry(peer_key, advertised_addr, port, seen, p2p);
                if !self.table.lock().unwrap().acceptable(&e) {
                    return err("Invalid announce");
                }
                self.admit(e, from); // even without room for it here, it is welcome to use the network
                let peers = self.table.lock().unwrap().wire_entries(peer_key);
                (Message::Welcome { 
                    peers,
                    advertised_addr: self.advertised_addr(),
                    p2p: self.p2p_addresses(),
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
                    (Message::Ack, _) => Ok(()),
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

fn handle_connection(node: Arc<Node>, mut stream: impl Wire + 'static, peer_ip: Option<IpAddr>) {
    stream.set_timeouts((Some(Duration::from_secs(300)), Some(Duration::from_secs(60))));
    let password = node.password();
    let mut channel = match Channel::accept(stream, &node.secret, password.as_deref()) {
        Ok(c) => c,
        Err(_) => return,
    };
    let peer_key = channel.remote_key().to_string();
    let from = channel.remote_ip();

    loop {
        let (msg, body) = match read_frame(&mut channel) {
            Ok(v) => v,
            Err(_) => break,
        };
        // It got in under a password that no longer counts.
        if password.as_ref().map(Arc::as_ptr) != node.password().as_ref().map(Arc::as_ptr) { break; }
        let (reply, reply_body) = node.handle(msg, body, peer_ip, from, &peer_key);
        if write_frame(&mut channel, &reply, &reply_body).is_err() {
            break;
        }
    }
}
