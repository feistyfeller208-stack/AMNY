use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use crate::henzi::fragment::{node_id, now_secs, position_bytes, xor_distance};
use crate::network::p2p::valid_addresses;
use crate::network::protocol::PeerWire;

/// The most nodes we use.
pub const MAX_NODES: usize = 256;
/// The most we keep that we have only heard of.
pub const MAX_UNCHECKED: usize = 64;
const MAX_FAILURES: u32 = 3;
const MAX_PEERS_PER_MESSAGE: usize = 64;
const MAX_HOST_LEN: usize = 253;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeEntry {
    pub public_key: String,
    pub ip: String, // Changed from IpAddr to String to allow hostnames (e.g. ngrok.io)
    pub port: u16,
    /// Where libp2p can reach it. A node may have only this, or only the address above.
    #[serde(default)]
    pub p2p: Vec<String>,
    pub last_seen: u64,
    #[serde(default)]
    pub failures: u32,
    /// Whether we have reached it at this address ourselves. Until then it may not exist,
    /// so we store nothing with it and do not tell others about it.
    #[serde(default)]
    pub checked: bool,
    /// The network we reached it in or, until then, the one we heard about it from.
    #[serde(default)]
    network: String,
    /// How far away whoever gave us these addresses is.
    #[serde(default)]
    pub told_from: Distance,
    /// What it can do (see `protocol::VERSION`), once it has told us.
    #[serde(default)]
    pub version: Option<u32>,
    /// When it joined the list, and its place in the queue to be contacted.
    #[serde(skip)]
    joined: u64,
    #[serde(skip)]
    turn: u64,
}

/// Addresses that probably belong to one person or company. Having many of them within
/// one network is cheap, having some in many networks is not.
pub fn network_of(ip: Option<IpAddr>) -> String {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(ip)) => {
            let [a, b, c, _] = ip.octets();
            format!("{a}.{b}.{c}")
        }
        Some(IpAddr::V6(ip)) => {
            let [a, b, c, ..] = ip.segments();
            format!("{a:x}:{b:x}:{c:x}")
        }
        None => String::new(),
    }
}

/// How far away an address is. Someone who tells us about an address must be at least as
/// close to it as we are. Otherwise a stranger could have us connect to machines in our own
/// home network that they cannot reach, and learn from our reaction what is there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Distance {
    #[default]
    ThisMachine,
    HomeNetwork,
    Internet,
}

pub fn distance(ip: IpAddr) -> Distance {
    let (machine, home) = match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            // 100.64.0.0/10 is used by providers and by private networks such as Tailscale.
            (a == 0 || ip.is_loopback() || a >= 224, ip.is_private() || ip.is_link_local() || (a == 100 && b & 0xC0 == 64))
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            (ip.is_loopback() || ip.is_unspecified() || ip.is_multicast(), first & 0xFE00 == 0xFC00 || first & 0xFFC0 == 0xFE80)
        }
    };
    if machine { Distance::ThisMachine } else if home { Distance::HomeNetwork } else { Distance::Internet }
}

/// Where a connection comes from or goes to.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    /// Where the other side really is, or the relay in between.
    pub ip: Option<IpAddr>,
    /// The other side's libp2p identity, if we do not know its own address.
    pub relayed: Option<String>,
}

impl Origin {
    pub fn network(&self) -> String { network_of(self.ip) }

    /// Tells apart who is in one network, or behind one relay.
    pub fn address(&self) -> String {
        self.relayed.clone().or(self.ip.map(|ip| ip.to_canonical().to_string())).unwrap_or_default()
    }

    /// Whoever comes through a relay can be anywhere.
    pub fn distance(&self) -> Distance {
        if self.relayed.is_some() { return Distance::Internet; }
        self.ip.map_or(Distance::Internet, distance)
    }
}

impl NodeEntry {
    pub fn new(public_key: String, ip: String, port: u16) -> Self {
        NodeEntry {
            public_key: public_key.to_lowercase(),
            ip,
            port,
            p2p: Vec::new(),
            last_seen: now_secs(),
            failures: 0,
            checked: false,
            network: String::new(),
            told_from: Distance::ThisMachine,
            version: None,
            joined: 0,
            turn: 0,
        }
    }

    /// `ip` is where a connection to it really went, whatever address it gave.
    pub fn reached_at(mut self, ip: Option<IpAddr>) -> Self {
        self.network = network_of(ip);
        self
    }

    pub fn same_addresses(&self, other: &NodeEntry) -> bool {
        (&self.ip, self.port, &self.p2p) == (&other.ip, other.port, &other.p2p)
    }

    pub fn same_network(&self, other: &NodeEntry) -> bool {
        self.network == other.network
    }

    pub fn with_p2p(mut self, addresses: Vec<String>) -> Self {
        self.p2p = valid_addresses(addresses);
        self
    }

    pub fn told_by(mut self, distance: Distance) -> Self {
        self.told_from = distance;
        self
    }

    pub fn with_version(mut self, version: u32) -> Self {
        self.version = Some(version);
        self
    }

    /// Whether there is an address for a plain TCP connection.
    pub fn has_direct_address(&self) -> bool {
        !self.ip.is_empty() && self.port != 0
    }
}

#[derive(Debug, Clone)]
pub enum Holder {
    Local,
    Remote(NodeEntry),
}

#[derive(Serialize, Deserialize, Default)]
struct NodesFile {
    bootstrap: Option<String>,
    nodes: Vec<NodeEntry>,
}

pub struct NodeTable {
    my_key: String,
    my_id: [u8; 32],
    nodes: HashMap<String, NodeEntry>,
    clock: u64,
    pub bootstrap: Option<String>,
}

pub fn valid_key(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

impl NodeTable {
    pub fn new(my_key: &str) -> Self {
        let my_id = hex::decode(my_key)
            .map(|b| node_id(&b))
            .unwrap_or([0u8; 32]);
        NodeTable {
            my_key: my_key.to_lowercase(),
            my_id,
            nodes: HashMap::new(),
            clock: 0,
            bootstrap: None,
        }
    }

    pub fn load(path: &Path, my_key: &str) -> Self {
        let mut table = NodeTable::new(my_key);
        if let Ok(data) = fs::read_to_string(path) {
            if let Ok(file) = serde_json::from_str::<NodesFile>(&data) {
                table.bootstrap = file.bootstrap;
                for mut e in file.nodes {
                    e.public_key = e.public_key.to_lowercase();
                    e.failures = 0;
                    table.insert(e);
                }
            }
        }
        table
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut nodes: Vec<NodeEntry> = self.nodes.values().cloned().collect();
        nodes.sort_by_key(|e| e.joined);
        let file = NodesFile { bootstrap: self.bootstrap.clone(), nodes };
        let data = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
        fs::write(path, data).map_err(|e| format!("Failed to save node list: {}", e))
    }

    /// Whether this can be a node at all.
    pub fn acceptable(&self, e: &NodeEntry) -> bool {
        valid_key(&e.public_key)
            && e.public_key != self.my_key
            && (e.has_direct_address() || !e.p2p.is_empty())
            && e.ip.len() <= MAX_HOST_LEN
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Nodes we use and nodes we have only heard of have separate room, so the second
    /// kind can never push out the first.
    fn insert(&mut self, mut e: NodeEntry) -> bool {
        if !self.acceptable(&e) || !self.make_room(&e) {
            return false;
        }
        let now = self.tick();
        (e.joined, e.turn) = match self.nodes.get(&e.public_key) {
            Some(old) if old.checked == e.checked => (old.joined, old.turn),
            _ => (now, now),
        };
        self.nodes.insert(e.public_key.clone(), e);
        true
    }

    /// When there is no room left, a node that did not answer goes first. Otherwise the
    /// network with the most nodes gives up its newest one, but only to a network that has
    /// fewer. So whoever fills the list from one place cannot keep others out, and nodes
    /// that have been here for long stay.
    fn make_room(&mut self, e: &NodeEntry) -> bool {
        let limit = if e.checked { MAX_NODES } else { MAX_UNCHECKED };
        let rivals = || self.nodes.values().filter(|o| o.checked == e.checked && o.public_key != e.public_key);
        if rivals().count() < limit {
            return true;
        }
        let silent = rivals().filter(|o| o.failures > 0).max_by_key(|o| (o.failures, o.joined));
        if let Some(key) = silent.map(|o| o.public_key.clone()) {
            return self.nodes.remove(&key).is_some();
        }
        let mut sizes: HashMap<&str, usize> = HashMap::new();
        for o in rivals() {
            *sizes.entry(&o.network).or_default() += 1;
        }
        let own = sizes.get(e.network.as_str()).copied().unwrap_or(0);
        let Some((largest, size)) = sizes.into_iter().max_by_key(|&(network, size)| (size, network)) else { return false };
        if own + 1 >= size {
            return false;
        }
        let newest = rivals().filter(|o| o.network == largest).max_by_key(|o| o.joined).map(|o| o.public_key.clone());
        newest.is_some_and(|key| self.nodes.remove(&key).is_some())
    }

    /// Adds or updates a node that we have just reached at this address.
    pub fn upsert_direct(&mut self, mut e: NodeEntry) -> bool {
        e.public_key = e.public_key.to_lowercase();
        e.checked = true;
        e.failures = 0;
        e.last_seen = now_secs();
        self.insert(e)
    }

    /// Adds or updates a node that has proven its key to us from `from`, but that we have
    /// not reached at this address. `tried` says whether that is because it did not answer.
    pub fn upsert_unchecked(&mut self, mut e: NodeEntry, from: Option<IpAddr>, tried: bool) -> bool {
        e.public_key = e.public_key.to_lowercase();
        e.checked = false;
        e.failures = tried as u32;
        e.network = network_of(from);
        self.insert(e)
    }

    /// Adds a node somebody told us about. That never changes what we already know.
    pub fn learn(&mut self, mut e: NodeEntry) -> bool {
        e.public_key = e.public_key.to_lowercase();
        e.checked = false;
        !self.nodes.contains_key(&e.public_key) && self.insert(e)
    }

    /// The nodes to contact now, out of those we use or those we have only heard of.
    /// Everyone gets a turn, whatever their keys are.
    pub fn next_in_turn(&mut self, checked: bool, count: usize) -> Vec<NodeEntry> {
        let mut waiting: Vec<NodeEntry> = self.nodes.values().filter(|e| e.checked == checked).cloned().collect();
        waiting.sort_by_key(|e| e.turn);
        waiting.truncate(count);
        for e in &waiting {
            let turn = self.tick();
            if let Some(e) = self.nodes.get_mut(&e.public_key) { e.turn = turn; }
        }
        waiting
    }

    /// Merges a peer list received from `via_host`. 
    /// If a peer sends its IP as loopback (127.0.0.1) and the connection didn't come 
    /// from loopback, we replace it with the host that told us about it.
    /// `via_host` is empty if we heard this over libp2p. Then such an IP is dropped.
    /// `distance` is how far away that node is.
    pub fn merge_wire_peers(&mut self, peers: Vec<PeerWire>, via_host: &str, distance: Distance) {
        let via_loopback = via_host.eq_ignore_ascii_case("localhost") 
            || via_host == "127.0.0.1" 
            || via_host == "::1";
        // Host names are free to invent, so everyone who goes by one shares one network.
        let told_from = via_host.parse().ok();

        for p in peers.into_iter().take(MAX_PEERS_PER_MESSAGE) {
            let ip_str = if (p.ip == "127.0.0.1" || p.ip == "::1") && !via_loopback {
                via_host.to_string()
            } else {
                p.ip
            };
            self.learn(NodeEntry::new(p.public_key, ip_str, p.port).with_p2p(p.p2p).reached_at(told_from).told_by(distance));
        }
    }

    pub fn get(&self, key: &str) -> Option<NodeEntry> {
        self.nodes.get(key).cloned()
    }

    pub fn set_version(&mut self, key: &str, version: Option<u32>) {
        if let Some(e) = self.nodes.get_mut(key) { e.version = version; }
    }

    pub fn mark_failed(&mut self, key: &str) {
        let remove = match self.nodes.get_mut(key) {
            Some(e) => {
                e.failures += 1;
                e.failures >= MAX_FAILURES
            }
            None => false,
        };
        if remove {
            self.nodes.remove(key);
        }
    }

    /// Uses no node until we have reached it again.
    pub fn recheck_all(&mut self) {
        for e in self.nodes.values_mut() {
            e.checked = false;
            e.failures = 0;
        }
    }

    /// Every node we know of, including those we have only heard of.
    pub fn entries(&self) -> Vec<NodeEntry> {
        let mut v: Vec<NodeEntry> = self.nodes.values().cloned().collect();
        v.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        v
    }

    pub fn wire_entries(&self, exclude_key: &str) -> Vec<PeerWire> {
        self.nodes
            .values()
            .filter(|e| e.checked && e.public_key != exclude_key.to_lowercase())
            .take(MAX_PEERS_PER_MESSAGE)
            .map(|e| PeerWire {
                public_key: e.public_key.clone(),
                ip: e.ip.clone(),
                port: e.port,
                p2p: e.p2p.clone(),
            })
            .collect()
    }

    /// How many nodes we use.
    pub fn count(&self) -> usize {
        self.nodes.values().filter(|e| e.checked).count()
    }

    pub fn ranked(&self, position: &str) -> Vec<Holder> {
        let target = match position_bytes(position) {
            Some(t) => t,
            None => return vec![Holder::Local],
        };
        let mut items: Vec<([u8; 32], Holder)> = Vec::with_capacity(self.nodes.len() + 1);
        items.push((xor_distance(&self.my_id, &target), Holder::Local));
        for e in self.nodes.values().filter(|e| e.checked) {
            if let Ok(pk) = hex::decode(&e.public_key) {
                items.push((xor_distance(&node_id(&pk), &target), Holder::Remote(e.clone())));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items.into_iter().map(|(_, h)| h).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> String {
        hex::encode([n; 32])
    }

    #[test]
    fn loopback_peers_are_rewritten_to_the_host_that_told_us() {
        let mut t = NodeTable::new(&key(1));
        let peers = vec![PeerWire { public_key: key(2), ip: "127.0.0.1".into(), port: 7778, p2p: vec![] }];
        t.merge_wire_peers(peers, "192.168.100.66", Distance::HomeNetwork);
        let e = t.entries();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].ip, "192.168.100.66");
        assert_eq!(e[0].port, 7778);
    }

    #[test]
    fn loopback_stays_loopback_when_told_by_a_loopback_host() {
        let mut t = NodeTable::new(&key(1));
        let peers = vec![PeerWire { public_key: key(2), ip: "127.0.0.1".into(), port: 7778, p2p: vec![] }];
        t.merge_wire_peers(peers, "127.0.0.1", Distance::ThisMachine);
        assert_eq!(t.entries()[0].ip, "127.0.0.1");
    }

    #[test]
    fn gossip_cannot_overwrite_a_node_we_met_directly() {
        let mut t = NodeTable::new(&key(1));
        t.upsert_direct(NodeEntry::new(key(2), "10.0.0.5".into(), 7777));
        let liar = vec![PeerWire { public_key: key(2), ip: "6.6.6.6".into(), port: 1, p2p: vec![] }];
        t.merge_wire_peers(liar, "10.0.0.9", Distance::HomeNetwork);
        assert_eq!(t.entries()[0].ip, "10.0.0.5");
    }

    #[test]
    fn a_node_never_lists_itself_and_rejects_bad_keys() {
        let mut t = NodeTable::new(&key(1));
        assert!(!t.upsert_direct(NodeEntry::new(key(1), "10.0.0.1".into(), 7777)));
        assert!(!t.upsert_direct(NodeEntry::new("nothex".into(), "10.0.0.1".into(), 7777)));
        assert!(!t.upsert_direct(NodeEntry::new(key(3), "10.0.0.1".into(), 0)));
    }

    fn numbered(n: usize) -> NodeEntry {
        NodeEntry::new(format!("{:064x}", n + 1000), "10.0.0.1".into(), 7777)
    }

    fn ip(s: &str) -> Option<IpAddr> { Some(s.parse().unwrap()) }

    #[test]
    fn a_full_list_makes_room_for_other_networks_but_not_for_its_largest() {
        let mut t = NodeTable::new(&key(1));
        assert!(t.upsert_direct(numbered(0).reached_at(ip("9.9.9.9"))));
        for n in 1..=MAX_NODES {
            // One machine with many addresses in one network.
            t.upsert_direct(numbered(n).reached_at(ip(&format!("6.6.6.{}", n % 250))));
        }
        assert_eq!(t.count(), MAX_NODES);
        assert!(!t.upsert_direct(numbered(998).reached_at(ip("6.6.6.6"))));

        assert!(t.upsert_direct(numbered(999).reached_at(ip("7.7.7.7"))));
        assert_eq!(t.count(), MAX_NODES);
        let listed = |n: usize| t.get(&numbered(n).public_key).is_some();
        assert!(listed(0) && listed(999) && listed(1), "small networks and old nodes stay");
        assert!(!listed(MAX_NODES - 1), "the newest of the largest network goes");
    }

    #[test]
    fn a_full_list_gives_up_a_node_that_does_not_answer_first() {
        let mut t = NodeTable::new(&key(1));
        for n in 0..MAX_NODES { t.upsert_direct(numbered(n)); }
        assert!(!t.upsert_direct(numbered(999)));
        t.mark_failed(&numbered(7).public_key);
        assert!(t.upsert_direct(numbered(999)));
        assert!(t.get(&numbered(7).public_key).is_none());
        assert_eq!(t.count(), MAX_NODES);
    }

    #[test]
    fn nodes_we_only_heard_of_are_not_used_or_passed_on_and_take_no_room() {
        let mut t = NodeTable::new(&key(1));
        let wire = |n: usize| PeerWire { public_key: numbered(n).public_key, ip: "10.0.0.1".into(), port: 1, p2p: vec![] };
        for n in 0..1000 { t.merge_wire_peers(vec![wire(n)], "6.6.6.6", Distance::Internet); }
        assert_eq!((t.count(), t.entries().len()), (0, MAX_UNCHECKED));
        assert_eq!(t.ranked(&key(9)).len(), 1);
        assert!(t.wire_entries("").is_empty());

        // Somebody else's tip is still heard, and one who reaches us from there too.
        t.merge_wire_peers(vec![wire(2000)], "7.7.7.7", Distance::Internet);
        assert!(t.get(&numbered(2000).public_key).is_some());
        assert!(t.upsert_unchecked(numbered(2001), ip("8.8.8.8"), false));
        for n in 0..MAX_NODES { assert!(t.upsert_direct(numbered(n + 3000))); }
        assert_eq!((t.count(), t.entries().len()), (MAX_NODES, MAX_NODES + MAX_UNCHECKED));
    }

    #[test]
    fn everyone_gets_a_turn_in_order_of_arrival() {
        let mut t = NodeTable::new(&key(1));
        for n in [5, 3, 9] { t.upsert_direct(numbered(n)); }
        let mut turn = |count| t.next_in_turn(true, count).into_iter().map(|e| e.public_key).collect::<Vec<_>>();
        let keys = |list: &[usize]| list.iter().map(|&n| numbered(n).public_key).collect::<Vec<_>>();
        assert_eq!(turn(2), keys(&[5, 3]));
        assert_eq!(turn(2), keys(&[9, 5]));
        assert_eq!(turn(9), keys(&[3, 9, 5]));
    }

    #[test]
    fn networks_are_told_apart_by_where_a_connection_went() {
        assert_eq!(network_of(ip("203.0.113.7")), network_of(ip("::ffff:203.0.113.200")));
        assert_ne!(network_of(ip("203.0.113.7")), network_of(ip("203.0.114.7")));
        assert_eq!(network_of(ip("2001:db8:1:2::1")), network_of(ip("2001:db8:1:ff::9")));
        assert_ne!(network_of(ip("2001:db8:1::1")), network_of(ip("2001:db8:2::1")));
    }

    #[test]
    fn addresses_are_told_apart_by_how_far_away_they_are() {
        let of = |list: &[&str]| list.iter().map(|s| distance(s.parse().unwrap())).collect::<Vec<_>>();
        for (expected, list) in [
            (Distance::ThisMachine, &["127.0.0.1", "127.9.9.9", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "224.0.0.1", "255.255.255.255", "ff02::1"][..]),
            (Distance::HomeNetwork, &["192.168.1.1", "10.1.2.3", "172.16.0.1", "172.31.255.1", "169.254.1.1", "100.64.0.1", "100.127.1.1", "fd12::1", "fe80::1", "::ffff:10.0.0.1"][..]),
            (Distance::Internet, &["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.0.1", "192.169.0.1", "2001:db8::1", "::ffff:8.8.8.8"][..]),
        ] {
            assert_eq!(of(list), vec![expected; list.len()], "{:?}", list);
        }
        assert!(Distance::ThisMachine < Distance::HomeNetwork && Distance::HomeNetwork < Distance::Internet);
        let relayed = Origin { ip: Some("127.0.0.1".parse().unwrap()), relayed: Some("x".into()) };
        assert_eq!((relayed.distance(), Origin::default().distance()), (Distance::Internet, Distance::Internet));
    }

    #[test]
    fn ranking_is_deterministic_and_includes_us() {
        let mut t = NodeTable::new(&key(1));
        t.upsert_direct(NodeEntry::new(key(2), "10.0.0.2".into(), 7777));
        t.upsert_direct(NodeEntry::new(key(3), "10.0.0.3".into(), 7777));
        let pos = hex::encode([9u8; 32]);
        let a = t.ranked(&pos);
        let b = t.ranked(&pos);
        assert_eq!(a.len(), 3);
        assert_eq!(format!("{:?}", a), format!("{:?}", b));
        assert!(a.iter().any(|h| matches!(h, Holder::Local)));
    }
}