//! What a node does when somebody tries to fill its list of nodes.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use amny::crypto::keys::KeyPair;
use amny::network::channel::Channel;
use amny::network::nodes::{Holder, NodeEntry};
use amny::network::protocol::{read_frame, write_frame, Message, PeerWire};
use amny::node::runtime::{dial, Node};
use amny::node::transfer::{receive_next, send_file};

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

fn spawn(name: &str) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_flood_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    T { node, keys, dir }
}

fn address(t: &T) -> String {
    format!("127.0.0.1:{}", t.node.port)
}

/// The nodes `on` would store fragments with.
fn used(on: &T) -> Vec<String> {
    on.node.ranked(&"00".repeat(32)).into_iter().filter_map(|h| match h {
        Holder::Remote(e) => Some(e.public_key),
        Holder::Local => None,
    }).collect()
}

fn made_up() -> PeerWire {
    // Nothing listens on port 1, so finding that out is quick.
    PeerWire { public_key: KeyPair::generate().public_key_hex(), ip: "127.0.0.1".into(), port: 1, p2p: vec![] }
}

/// Announces `keys` to `to` the way a node at `port` would.
fn announce(keys: &KeyPair, to: &T, port: u16) -> Message {
    let mut c = Channel::connect(dial("127.0.0.1", to.node.port, 3).unwrap(), &keys.secret, None, None).unwrap();
    write_frame(&mut c, &Message::Announce { port, advertised_addr: None, p2p: vec![], version: 1 }, &[]).unwrap();
    read_frame(&mut c).unwrap().0
}

/// One listener that proves whichever key is current, and invents nodes when asked for any.
struct Attacker {
    port: u16,
    current: Arc<Mutex<Arc<KeyPair>>>,
    connections: Arc<AtomicUsize>,
}

fn attacker() -> Attacker {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let current = Arc::new(Mutex::new(Arc::new(KeyPair::generate())));
    let connections = Arc::new(AtomicUsize::new(0));
    let (now, count) = (Arc::clone(&current), Arc::clone(&connections));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let keys = Arc::clone(&now.lock().unwrap());
            thread::spawn(move || {
                let Ok(mut c) = Channel::accept(stream, &keys.secret, None) else { return };
                while let Ok((msg, _)) = read_frame(&mut c) {
                    let reply = match msg {
                        Message::Announce { .. } => Message::Welcome {
                            peers: (0..64).map(|_| made_up()).collect(), advertised_addr: None, p2p: vec![], version: 1,
                        },
                        _ => Message::Ack,
                    };
                    if write_frame(&mut c, &reply, &[]).and_then(|_| c.flush().map_err(|e| e.to_string())).is_err() { return; }
                }
            });
        }
    });
    Attacker { port, current, connections }
}

fn send(from: &T) -> usize {
    let src = from.dir.join("f.bin");
    fs::write(&src, vec![7u8; 60_000]).unwrap();
    send_file(&from.node, &from.keys.secret, &KeyPair::generate().public_key_hex(), &src, 1, &mut |_| {})
        .unwrap().min_remote_replicas
}

#[test]
fn made_up_nodes_get_no_place_in_the_list() {
    let a = spawn("ma");
    let bad = attacker();
    let bad_key = bad.current.lock().unwrap().public_key_hex();
    a.node.join(&format!("127.0.0.1:{}", bad.port)).unwrap();
    for _ in 0..6 { a.node.gossip_once(); }
    assert_eq!(used(&a), vec![bad_key.clone()], "only the node that is really there");

    // We do not pass them on either.
    let Message::Welcome { peers, .. } = announce(&KeyPair::generate(), &a, 1) else { panic!("should be welcome") };
    assert_eq!(peers.into_iter().map(|p| p.public_key).collect::<Vec<_>>(), vec![bad_key]);

    // An honest node still gets in, and uses only what is there.
    let [b, c] = [spawn("mb"), spawn("mc")];
    for t in [&c, &b] {
        t.node.join(&address(&a)).unwrap();
        assert!(used(&a).contains(&t.keys.public_key_hex()));
    }
    assert_eq!(used(&b).len(), 3);
    assert!(send(&b) >= 2);
}

#[test]
fn announcing_many_keys_without_running_them_gets_no_place() {
    let a = spawn("ka");
    for _ in 0..300 {
        let reply = announce(&KeyPair::generate(), &a, 1);
        assert!(matches!(reply, Message::Welcome { .. }), "got {:?}", reply);
    }
    assert!(used(&a).is_empty());

    let b = spawn("kb");
    b.node.join(&address(&a)).unwrap();
    assert_eq!(used(&a), vec![b.keys.public_key_hex()]);
    assert_eq!(send(&a), 1);
}

/// Loopback has more than one address everywhere but on macOS.
#[test]
#[cfg(not(target_os = "macos"))]
fn one_machine_with_many_keys_cannot_keep_others_out() {
    let a = spawn("oa");
    let bad = attacker();
    for _ in 0..300 {
        let keys = Arc::new(KeyPair::generate());
        *bad.current.lock().unwrap() = Arc::clone(&keys);
        announce(&keys, &a, bad.port);
    }
    assert_eq!(used(&a).len(), 256, "they all answered, so they fill the list");

    let b = spawn("ob");
    b.node.set_advertised_addr(Some(format!("127.0.1.1:{}", b.node.port))).unwrap();
    b.node.join(&address(&a)).unwrap();
    let list = used(&a);
    assert!(list.contains(&b.keys.public_key_hex()), "a node from elsewhere takes one of their places");
    assert_eq!(list.len(), 256);
}

#[test]
fn dead_nodes_are_noticed_however_many_others_answer() {
    let a = spawn("da");
    let alive: Vec<T> = (0..17).map(|i| spawn(&format!("da{}", i))).collect();
    for t in &alive { t.node.join(&address(&a)).unwrap(); }
    // Their keys come last, behind more nodes than are contacted in one round.
    for i in 0..10 {
        let gone = NodeEntry::new(format!("{}{:02x}", "ff".repeat(31), i), "127.0.0.1".into(), 1);
        assert!(a.node.table.lock().unwrap().upsert_direct(gone));
    }
    assert_eq!(used(&a).len(), 27);
    for _ in 0..6 { a.node.gossip_once(); }
    assert_eq!(used(&a).len(), 17);
}

#[test]
fn a_flood_is_not_believed_again_after_a_restart() {
    let b = spawn("rb");
    let keys = KeyPair::generate();
    let dir = b.dir.join("a");
    fs::create_dir_all(&dir).unwrap();
    // As an older version saved it: nothing says which of these were ever reached.
    let node = |key: String, port: u16| format!(r#"{{"public_key":"{}","ip":"127.0.0.1","port":{},"last_seen":1,"failures":0}}"#, key, port);
    let mut nodes = vec![node(b.keys.public_key_hex(), b.node.port)];
    nodes.extend((0..200).map(|_| node(KeyPair::generate().public_key_hex(), 1)));
    fs::write(dir.join("nodes.json"), format!(r#"{{"bootstrap":null,"nodes":[{}]}}"#, nodes.join(","))).unwrap();

    let a = T { node: Node::start(&keys, 0, dir.clone()).unwrap(), keys, dir };
    assert!(used(&a).is_empty());
    a.node.gossip_once();
    assert_eq!(used(&a), vec![b.keys.public_key_hex()]);
    a.node.save_table();
    a.node.shutdown();

    let again = T { node: Node::start(&a.keys, 0, a.dir.clone()).unwrap(), keys: a.keys, dir: a.dir };
    assert_eq!(used(&again), vec![b.keys.public_key_hex()], "what was reached before is used at once");
}

#[test]
fn announcing_again_and_again_does_not_make_us_connect_every_time() {
    let a = spawn("ca");
    let target = attacker(); // proves another key than the one announced
    let keys = KeyPair::generate();
    for _ in 0..20 { announce(&keys, &a, target.port); }
    assert_eq!(target.connections.load(Ordering::SeqCst), 1);
    assert!(used(&a).is_empty());
}

#[test]
fn an_attacker_who_keeps_us_busy_does_not_delay_others() {
    let a = spawn("sa");
    // Accepts connections and then says nothing, so that trying it takes long.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    for _ in 0..40 {
        let mut c = Channel::connect(dial("127.0.0.1", a.node.port, 3).unwrap(), &KeyPair::generate().secret, None, None).unwrap();
        write_frame(&mut c, &Message::Announce { port, advertised_addr: None, p2p: vec![], version: 1 }, &[]).unwrap();
        thread::spawn(move || read_frame(&mut c).map(|_| ()));
    }
    thread::sleep(std::time::Duration::from_millis(500));

    // From another network, which every address but 127.0.0.x is.
    let ip = amny::network::p2p::local_ip().expect("this test needs a network");
    let b = spawn("sb");
    b.node.join(&format!("{}:{}", ip, a.node.port)).unwrap();
    assert_eq!(used(&a), vec![b.keys.public_key_hex()]);
}

#[test]
fn fragments_on_our_own_disk_are_found_however_many_nodes_we_know() {
    let a = spawn("fa");
    let b = spawn("fb");
    b.node.join(&address(&a)).unwrap();
    let src = b.dir.join("f.bin");
    fs::write(&src, vec![7u8; 60_000]).unwrap();
    send_file(&b.node, &b.keys.secret, &a.keys.public_key_hex(), &src, 1, &mut |_| {}).unwrap();
    b.node.shutdown();

    for _ in 0..200 {
        let other = NodeEntry::new(KeyPair::generate().public_key_hex(), "127.0.0.1".into(), 1);
        a.node.table.lock().unwrap().upsert_direct(other);
    }
    let got = receive_next(&a.node, &a.keys.secret, &b.keys.public_key_hex(), 1, &a.dir.join("received"), None, &mut |_| {}).unwrap();
    assert!(got.file().is_some());
    assert_eq!(a.node.store.lock().unwrap().count(), 0, "and they are cleaned up afterwards");
}

#[test]
fn a_node_that_comes_back_is_used_again_at_once() {
    let a = spawn("ba");
    let b = spawn("bb");
    b.node.join(&address(&a)).unwrap();
    let key = b.keys.public_key_hex();
    a.node.table.lock().unwrap().mark_failed(&key);
    b.node.announce_to("127.0.0.1", a.node.port, None).unwrap();
    let e = a.node.known_nodes().into_iter().find(|e| e.public_key == key).unwrap();
    assert!(e.checked && e.failures == 0);
}
