//! Real nodes connected through libp2p, with a real relay, inside one process.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use amny::crypto::keys::KeyPair;
use amny::network::channel::Channel;
use amny::network::nodes::NodeEntry;
use amny::network::p2p::{parse_relay, start_relay, valid_addresses, P2p};
use amny::network::protocol::{read_frame, write_frame, Message};
use amny::node::runtime::Node;
use amny::node::transfer::{receive_next, send_file};
use libp2p::identity::Keypair;

const WAIT: Duration = Duration::from_secs(10);

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

fn relay() -> String {
    start_relay(Keypair::generate_ed25519(), "127.0.0.1".parse().unwrap(), 0, 1 << 30).unwrap()
}

fn spawn(name: &str, relay: Option<&str>) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_libp2p_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    node.set_relay(relay.map(str::to_string)).unwrap();
    node.enable_p2p().unwrap();
    if relay.is_some() {
        assert!(node.p2p().unwrap().home.wait_for_relay(WAIT), "the relay should accept us");
    }
    T { node, keys, dir }
}

fn relayed_address(t: &T) -> String {
    t.node.p2p().unwrap().home.relayed_address().unwrap()
}

fn entry(on: &T, of: &T) -> NodeEntry {
    let key = of.keys.public_key_hex();
    on.node.known_nodes().into_iter().find(|e| e.public_key == key).expect("should be known")
}

fn file(t: &T, len: usize) -> PathBuf {
    let path = t.dir.join("file.bin");
    fs::write(&path, (0..len as u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()).unwrap();
    path
}

fn noop(_: &str) {}

#[test]
fn a_file_arrives_between_nodes_that_only_know_each_others_relayed_address() {
    let relay = relay();
    let a = spawn("ra", Some(&relay));
    let b = spawn("rb", Some(&relay));
    a.node.join(&relayed_address(&b)).unwrap();

    // Neither has a TCP address for the other, so nothing can bypass libp2p.
    assert!(!entry(&a, &b).has_direct_address());
    assert!(!entry(&b, &a).has_direct_address());

    let src = file(&a, 5_000_000);
    let report = send_file(&a.node, &a.keys.secret, &b.keys.public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 1);

    a.node.shutdown();
    let got = receive_next(&b.node, &b.keys.secret, &a.keys.public_key_hex(), 1, &b.dir.join("received"), None, &mut noop)
        .unwrap().file()
        .expect("file should be waiting");
    assert_eq!(fs::read(got.saved_to).unwrap(), fs::read(src).unwrap());
}

#[test]
fn a_relayed_connection_becomes_direct_when_it_can() {
    let relay = relay();
    let a = spawn("da", Some(&relay));
    let b = spawn("db", Some(&relay));
    let address = relayed_address(&b);
    a.node.join(&address).unwrap();
    assert_eq!(a.node.p2p().unwrap().home.is_direct(&[address]), Some(true));
}

#[test]
fn nodes_that_join_over_tcp_switch_to_libp2p() {
    let a = spawn("ta", None);
    let b = spawn("tb", None);
    a.node.join(&format!("127.0.0.1:{}", b.node.port)).unwrap();
    assert!(!entry(&a, &b).p2p.is_empty(), "b's reply should contain its libp2p address");
    assert!(!entry(&b, &a).p2p.is_empty(), "so should a's announce");

    a.node.gossip_once();
    assert_eq!(a.node.p2p().unwrap().home.is_direct(&entry(&a, &b).p2p), Some(true));
    assert!(entry(&a, &b).has_direct_address(), "the TCP address is kept as a fallback");
}

#[test]
fn plain_tcp_is_used_when_libp2p_does_not_get_through() {
    let a = spawn("fa", None);
    let b = spawn("fb", None);
    let nowhere = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", Keypair::generate_ed25519().public().to_peer_id());
    a.node.table.lock().unwrap().upsert_direct(
        NodeEntry::new(b.keys.public_key_hex(), "127.0.0.1".into(), b.node.port).with_p2p(vec![nowhere]),
    );
    let report = send_file(&a.node, &a.keys.secret, &b.keys.public_key_hex(), &file(&a, 60_000), 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 1);
}

#[test]
fn a_relay_that_is_down_does_not_hold_up_connections() {
    let dead = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", Keypair::generate_ed25519().public().to_peer_id());
    let a = spawn("xa", None);
    let b = spawn("xb", None);
    a.node.set_relay(Some(dead)).unwrap();
    let started = std::time::Instant::now();
    a.node.announce_over_p2p(&b.node.p2p().unwrap().home.addresses(), Some(&b.keys.public_key_hex())).unwrap();
    assert!(started.elapsed() < Duration::from_secs(3), "took {:?}", started.elapsed());
}

#[test]
fn a_dropped_connection_can_be_replaced_at_once() {
    let a = P2p::start(&KeyPair::generate().secret, 0, None, |_| {}).unwrap();
    let secret = KeyPair::generate().secret;
    let start = || {
        let streams = Mutex::new(Vec::new());
        P2p::start(&secret, 0, None, move |s| streams.lock().unwrap().push(s)).unwrap()
    };
    let mut b = start();
    // Asking again races with noticing the drop, so once would rarely show a problem.
    for i in 0..40 {
        let mut stream = a.away.open(&b.home.addresses()).unwrap_or_else(|e| panic!("connection {}: {}", i, e));
        stream.write_all(b"hello").unwrap();
        let next = start(); // the same node, at another port
        b.stop();
        while !matches!(stream.read(&mut [0; 8]), Ok(0) | Err(_)) {}
        b = next;
    }
}

#[test]
fn a_libp2p_address_does_not_prove_who_a_node_is() {
    let a = spawn("ia", None);
    let impostor = spawn("ib", None);
    let addresses = impostor.node.p2p().unwrap().home.addresses();
    let victim = KeyPair::generate().public_key_hex();

    let err = a.node.announce_over_p2p(&addresses, Some(&victim)).unwrap_err();
    assert!(err.contains("different node"), "got: {}", err);
    assert!(a.node.known_nodes().is_empty());

    a.node.table.lock().unwrap().upsert_direct(NodeEntry::new(victim, String::new(), 0).with_p2p(addresses));
    let report = send_file(&a.node, &a.keys.secret, &impostor.keys.public_key_hex(), &file(&a, 60_000), 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 0);
}

#[test]
fn storage_requests_do_not_come_from_the_nodes_own_libp2p_identity() {
    let a = spawn("pa", None);
    let holder_keys = Arc::new(KeyPair::generate());
    let holder_key = holder_keys.public_key_hex();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    let secret = holder_keys.secret.clone();
    let holder = P2p::start(&secret, 0, None, move |stream| {
        let (keys, seen, peer) = (Arc::clone(&holder_keys), Arc::clone(&seen), stream.peer());
        thread::spawn(move || {
            let mut c = Channel::accept(stream, &keys.secret, None).unwrap();
            while let Ok((msg, _)) = read_frame(&mut c) {
                let reply = match msg {
                    Message::Announce { .. } => Message::Welcome { peers: vec![], advertised_addr: None, p2p: vec![], version: 1 },
                    _ => Message::Ack,
                };
                seen.lock().unwrap().push((peer, matches!(msg, Message::Put { .. })));
                if write_frame(&mut c, &reply, &[]).is_err() { return; }
            }
        });
    }).unwrap();
    let addresses = holder.home.addresses();

    a.node.announce_over_p2p(&addresses, Some(&holder_key)).unwrap();
    // Its reply names no address, so the one that just worked is kept.
    assert_eq!(a.node.known_nodes()[0].p2p, addresses);
    let report = send_file(&a.node, &a.keys.secret, &KeyPair::generate().public_key_hex(), &file(&a, 60_000), 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 1);

    let own = a.node.p2p().unwrap().home.id();
    let log = log.lock().unwrap();
    assert!(log.iter().any(|(peer, put)| !put && *peer == own), "the announce does come from it");
    assert_eq!(log.iter().filter(|(_, put)| *put).count(), 5);
    assert!(log.iter().all(|(peer, put)| !put || *peer != own));
}

#[test]
fn checking_a_newcomer_does_not_show_it_who_stores_our_fragments() {
    let a = spawn("na", None);
    let keys = Arc::new(KeyPair::generate());
    let key = keys.public_key_hex();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (own, log) = (Arc::clone(&keys), Arc::clone(&seen));
    let newcomer = P2p::start(&keys.secret, 0, None, move |stream| {
        log.lock().unwrap().push(stream.peer());
        let own = Arc::clone(&own);
        thread::spawn(move || Channel::accept(stream, &own.secret, None).map(|_| ()));
    }).unwrap();

    let stream = newcomer.home.open(&a.node.p2p().unwrap().home.addresses()).unwrap();
    let mut c = Channel::connect(stream, &keys.secret, None, None).unwrap();
    write_frame(&mut c, &Message::Announce { port: 0, advertised_addr: None, p2p: newcomer.home.addresses(), version: 1 }, &[]).unwrap();
    assert!(matches!(read_frame(&mut c), Ok((Message::Welcome { .. }, _))));

    assert!(a.node.known_nodes().iter().any(|e| e.public_key == key && e.checked));
    assert_eq!(*seen.lock().unwrap(), vec![a.node.p2p().unwrap().home.id()]);
}

#[test]
fn the_relay_can_be_changed_while_running_and_is_remembered() {
    let relay = relay();
    let a = spawn("ca", None);
    let home = &a.node.p2p().unwrap().home;
    let id = home.id();
    assert_eq!(home.relayed_address(), None);

    assert!(a.node.set_relay(Some("example.com:4001".into())).is_err());
    assert_eq!(a.node.relay(), None, "a refused address changes nothing");

    a.node.set_relay(Some(relay.clone())).unwrap();
    assert!(home.wait_for_relay(WAIT));
    assert!(home.relayed_address().unwrap().starts_with(&relay));

    a.node.shutdown();
    let again = Node::start(&a.keys, 0, a.dir.clone()).unwrap();
    assert_eq!(again.relay(), Some(relay));
    again.enable_p2p().unwrap();
    let p2p = again.p2p().unwrap();
    assert!(p2p.home.wait_for_relay(WAIT));
    assert_eq!(p2p.home.id(), id, "the address others saved must stay valid");
    assert_ne!(p2p.away.id(), a.node.p2p().unwrap().away.id(), "but storage requests use a new identity");

    again.set_relay(None).unwrap();
    for _ in 0..100 {
        if p2p.home.relayed_address().is_none() { return; }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("still advertising the relay");
}

#[test]
fn addresses_from_other_nodes_are_checked() {
    let id = || Keypair::generate_ed25519().public().to_peer_id();
    let (one, two) = (id(), id());
    let good = format!("/ip4/10.0.0.1/tcp/4001/p2p/{}", one);
    let relayed = format!("/ip4/10.0.0.2/tcp/4001/p2p/{}/p2p-circuit/p2p/{}", two, one);

    assert_eq!(valid_addresses(vec![good.clone(), relayed.clone()]), vec![good.clone(), relayed.clone()]);
    let other = format!("/ip4/10.0.0.3/tcp/4001/p2p/{}", two);
    assert_eq!(valid_addresses(vec![good.clone(), other, "nonsense".into()]), vec![good.clone()], "all must lead to one peer");
    assert!(valid_addresses(vec!["/ip4/10.0.0.1/tcp/4001".into()]).is_empty(), "an address must name its peer");
    assert_eq!(valid_addresses(vec![good.clone(); 50]).len(), 3);

    assert!(parse_relay(&format!(" {}\n", good)).is_ok());
    for bad in ["", "/ip4/10.0.0.1/tcp/4001", &relayed] {
        assert!(parse_relay(bad).is_err(), "should refuse '{}'", bad);
    }
}
