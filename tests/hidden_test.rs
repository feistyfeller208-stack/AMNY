//! Nodes that hold fragments must not see the IP address of who stores or collects them.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use amny::crypto::keys::KeyPair;
use amny::network::channel::Channel;
use amny::network::nodes::NodeEntry;
use amny::network::p2p::start_relay;
use amny::network::protocol::{read_frame, write_frame, Message};
use amny::node::forward::MAX_FORWARDS;
use amny::node::runtime::{dial, Node};
use amny::node::transfer::{receive_next, send_file, ReceiveReport, SendReport};
use libp2p::identity::Keypair;

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

impl T {
    fn key(&self) -> String { self.keys.public_key_hex() }
    fn stored(&self) -> usize { self.node.store.lock().unwrap().count() }
}

impl Drop for T {
    fn drop(&mut self) {
        self.node.shutdown();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn spawn(name: &str) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_hidden_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    T { node, keys, dir }
}

fn knows(who: &T, key: String, port: u16) {
    assert!(who.node.table.lock().unwrap().upsert_direct(NodeEntry::new(key, "127.0.0.1".into(), port)));
}

fn introduce(nodes: &[&T]) {
    for a in nodes {
        for b in nodes.iter().filter(|b| b.key() != a.key()) { knows(a, b.key(), b.node.port); }
    }
}

/// Counts everyone who connects, and hangs up.
struct Trap { port: u16, hits: Arc<AtomicUsize> }

impl Trap {
    fn new() -> Trap {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let trap = Trap { port: listener.local_addr().unwrap().port(), hits: Arc::default() };
        let hits = Arc::clone(&trap.hits);
        thread::spawn(move || for _ in listener.incoming() { hits.fetch_add(1, Ordering::SeqCst); });
        trap
    }
    fn hits(&self) -> usize { self.hits.load(Ordering::SeqCst) }
}

/// `who` knows `holder`, but only at an address where the trap sits. So only another node
/// can get `who` there.
fn knows_by_trap(who: &T, holder: &T) -> Trap {
    let trap = Trap::new();
    knows_as(who, holder.key(), trap.port, 2);
    trap
}

/// Nodes with a higher `rank` are only asked to pass something along if the others cannot.
fn knows_as(who: &T, key: String, port: u16, rank: usize) {
    knows(who, key.clone(), port);
    for _ in 0..rank { who.node.table.lock().unwrap().mark_failed(&key); }
}

fn noop(_: &str) {}

const SIZE: usize = 5_000_000;

fn data() -> Vec<u8> {
    (0..SIZE as u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect()
}

fn send(a: &T, to: &T) -> Result<SendReport, String> {
    let src = a.dir.join("f.bin");
    fs::write(&src, data()).unwrap();
    send_file(&a.node, &a.keys.secret, &to.key(), &src, 1, &mut noop)
}

fn collect(b: &T, from: &T) -> Option<ReceiveReport> {
    let got = receive_next(&b.node, &b.keys.secret, &from.key(), 1, &b.dir.join("received"), None, &mut noop).unwrap().file();
    if let Some(got) = &got { assert_eq!(fs::read(&got.saved_to).unwrap(), data()); }
    got
}

#[test]
fn holders_never_get_a_connection_from_either_side() {
    let [a, b, middle, second, h1, h2, h3] = ["ha", "hb", "hm", "hn", "h1", "h2", "h3"].map(spawn);
    introduce(&[&middle, &second, &h1, &h2, &h3]);
    let mut traps = Vec::new();
    for who in [&a, &b] {
        knows(who, middle.key(), middle.node.port);
        for h in [&h1, &h2, &h3] { traps.push(knows_by_trap(who, h)); }
    }
    // To delete, b also asks the one in between, and needs another one for that.
    knows(&b, second.key(), second.node.port);

    let sent = send(&a, &b).unwrap();
    assert!(sent.min_remote_replicas >= 2);
    assert_eq!(sent.seen_by, 0);
    assert!(h1.stored() + h2.stored() + h3.stored() >= 20);
    assert_eq!(middle.stored(), 0, "the one that sees who we are should not hold anything");

    a.node.shutdown();
    assert_eq!(collect(&b, &a).expect("should be waiting").seen_by, 0);
    assert_eq!(h1.stored() + h2.stored() + h3.stored(), 0, "deleted after it was collected");
    assert_eq!(traps.iter().map(Trap::hits).sum::<usize>(), 0);
}

#[test]
fn with_nobody_in_between_it_still_works_and_says_so() {
    let [a, b] = ["na", "nb"].map(spawn);
    introduce(&[&a, &b]);
    let sent = send(&a, &b).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (1, 1));
    a.node.shutdown();
    assert!(collect(&b, &a).is_some());
}

/// What a dishonest or broken node in between does when asked to pass a connection along.
#[derive(Clone, Copy)]
enum Does { HangUp, Refuse, SayYesAndAnswerItself, Alter, Record }

struct Middle { keys: Arc<KeyPair>, port: u16, asked: Arc<AtomicUsize>, seen: Arc<Mutex<Vec<u8>>> }

fn middle(does: Does, ports: HashMap<String, u16>) -> Middle {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let m = Middle {
        keys: Arc::new(KeyPair::generate()), port: listener.local_addr().unwrap().port(),
        asked: Arc::default(), seen: Arc::default(),
    };
    let (keys, asked, seen) = (Arc::clone(&m.keys), Arc::clone(&m.asked), Arc::clone(&m.seen));
    thread::spawn(move || for stream in listener.incoming().flatten() {
        let (keys, asked, seen, ports) = (Arc::clone(&keys), Arc::clone(&asked), Arc::clone(&seen), ports.clone());
        thread::spawn(move || {
            let Ok(mut c) = Channel::accept(stream, &keys.secret, None) else { return };
            let Ok((Message::Forward { to }, _)) = read_frame(&mut c) else { return };
            asked.fetch_add(1, Ordering::SeqCst);
            match does {
                Does::HangUp => return,
                Does::Refuse => {
                    let _ = write_frame(&mut c, &Message::Error { message: "no".into() }, &[]);
                    return;
                }
                _ => write_frame(&mut c, &Message::Ack, &[]).unwrap(),
            }
            if let Does::SayYesAndAnswerItself = does {
                // As if it were the holder, storing everything and keeping nothing.
                let Ok(mut inner) = Channel::accept(c, &keys.secret, None) else { return };
                while read_frame(&mut inner).is_ok() { write_frame(&mut inner, &Message::Ack, &[]).unwrap(); }
                return;
            }
            let (mut up, mut down) = amny::network::channel::Wire::split(Box::new(c)).unwrap();
            let mut to_holder = TcpStream::connect(("127.0.0.1", ports[&to])).unwrap();
            let mut from_holder = to_holder.try_clone().unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 65536];
                while let Ok(n @ 1..) = from_holder.read(&mut buf) {
                    if down.write_all(&buf[..n]).and_then(|_| down.flush()).is_err() { return; }
                }
                down.close();
            });
            let (mut buf, mut total) = ([0u8; 65536], 0);
            while let Ok(n @ 1..) = up.read(&mut buf) {
                seen.lock().unwrap().extend_from_slice(&buf[..n]);
                total += n;
                if matches!(does, Does::Alter) && total > 100_000 { buf[n / 2] ^= 1; }
                if to_holder.write_all(&buf[..n]).is_err() { return; }
            }
        });
    });
    m
}

#[test]
fn the_node_in_between_sees_no_positions_and_no_fragments() {
    let [a, b, h, h2] = ["ra", "rb", "rh", "ri"].map(spawn);
    let m = middle(Does::Record, HashMap::from([(h.key(), h.node.port), (h2.key(), h2.node.port)]));
    knows(&a, m.keys.public_key_hex(), m.port);
    knows_as(&a, h2.key(), h2.node.port, 1);
    let trap = knows_by_trap(&a, &h);
    assert_eq!(send(&a, &b).unwrap().min_remote_replicas, 2);
    assert_eq!(trap.hits(), 0);

    let seen = m.seen.lock().unwrap();
    assert!(seen.len() > 5 * SIZE / 3, "it did pass everything along");
    let has = |what: &[u8]| seen.windows(what.len()).any(|w| w == what);
    assert!(!has(b"position") && !has(b"\"Put\""));
    let mut files = 0;
    for f in fs::read_dir(h.dir.join("fragments")).unwrap().flatten() {
        let name = f.file_name().into_string().unwrap();
        let content = fs::read(f.path()).unwrap();
        assert!(!has(&name.as_bytes()[..64]) && !has(&content[content.len() / 2..][..32]));
        files += 1;
    }
    assert_eq!(files, 10);
}

#[test]
fn a_dishonest_node_in_between_achieves_nothing() {
    for (i, does) in [Does::HangUp, Does::Refuse, Does::SayYesAndAnswerItself, Does::Alter].into_iter().enumerate() {
        let [a, b, m1, m2, h1, h2] = ["da", "db", "dm", "dn", "dh", "di"].map(|n| spawn(&format!("{}{}", n, i)));
        let honest = [&m1, &m2, &h1, &h2];
        introduce(&honest);
        let bad = middle(does, honest.iter().map(|t| (t.key(), t.node.port)).collect());
        // The honest ones only get their turn after the bad one.
        for m in [&m1, &m2] { knows_as(&a, m.key(), m.node.port, 1); }
        knows(&a, bad.keys.public_key_hex(), bad.port);
        let traps = [&h1, &h2].map(|h| knows_by_trap(&a, h));
        let sent = send(&a, &b).unwrap();
        assert!(bad.asked.load(Ordering::SeqCst) > 0, "case {}", i);
        assert!(sent.min_remote_replicas >= 2, "case {}: {}", i, sent.min_remote_replicas);
        let stored: usize = honest.iter().map(|t| t.stored()).sum();
        assert!(stored >= 20, "case {}: only {} pieces really arrived", i, stored);
        assert_eq!(traps.iter().map(Trap::hits).sum::<usize>(), 0, "case {}", i);
    }
}

#[test]
fn a_holder_that_nobody_else_can_reach_does_not_get_our_address() {
    let [a, b, m, m2, h] = ["oa", "ob", "om", "on", "oh"].map(spawn);
    introduce(&[&m, &m2]); // they do not know h
    for x in [&m, &m2] { knows(&a, x.key(), x.node.port); }
    let trap = knows_by_trap(&a, &h);
    let sent = send(&a, &b).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    assert_eq!(trap.hits(), 0, "it would only have to refuse others to learn who we are");
}

/// How many of `count` nodes get a connection from somebody who looks for files, while
/// `offline` others and the sender are gone. `noticed` is whether they know that already.
fn reached_while_looking(name: &str, count: usize, offline: usize, noticed: bool, rounds: u64) -> usize {
    let nodes: Vec<T> = (0..count).map(|i| spawn(&format!("{}{}", name, i))).collect();
    let b = spawn(&format!("{}b", name));
    introduce(&nodes.iter().chain([&b]).collect::<Vec<_>>());
    let sender = KeyPair::generate().public_key_hex();
    knows_as(&b, sender.clone(), Trap::new().port, noticed as usize);
    for _ in 0..offline { knows_as(&b, KeyPair::generate().public_key_hex(), Trap::new().port, 1); }

    let counters: Vec<Arc<AtomicUsize>> = nodes.iter().map(|t| {
        // b reaches each of them through a counter.
        let (listener, hits, port) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(AtomicUsize::new(0)), t.node.port);
        knows(&b, t.key(), listener.local_addr().unwrap().port());
        let count = Arc::clone(&hits);
        thread::spawn(move || for stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let Ok(other) = TcpStream::connect(("127.0.0.1", port)) else { continue };
            thread::spawn(move || amny::node::forward::pipe(Box::new(stream), Box::new(other), || true));
        });
        hits
    }).collect();
    for sequence in 1..=rounds {
        let nothing = receive_next(&b.node, &b.keys.secret, &sender, sequence, &b.dir.join("received"), None, &mut noop).unwrap();
        assert!(nothing.file().is_none());
    }
    counters.iter().filter(|hits| hits.load(Ordering::SeqCst) > 0).count()
}

#[test]
fn holders_that_are_offline_do_not_make_more_nodes_see_us() {
    // In most rounds one that is gone is asked first, when nothing has worked yet.
    assert_eq!(reached_while_looking("ja", 4, 6, true, 6), 2);
    // Only the sender is gone, and that was a moment ago.
    assert_eq!(reached_while_looking("jb", 4, 0, false, 25), 2);
}

#[test]
fn a_transfer_goes_on_when_the_node_in_between_disappears() {
    let [a, b, h1, h2, h3] = ["ga", "gb", "g1", "g2", "g3"].map(spawn);
    let holders = [&h1, &h2, &h3];
    introduce(&holders);
    let ports: HashMap<String, u16> = holders.iter().map(|h| (h.key(), h.node.port)).collect();

    // Passes the first 3 MB along and is then gone for good.
    let (keys, gone, passed) = (Arc::new(KeyPair::generate()), Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    knows(&a, keys.public_key_hex(), listener.local_addr().unwrap().port());
    for h in holders {
        knows(&a, h.key(), h.node.port);
        a.node.table.lock().unwrap().mark_failed(&h.key());
    }
    let stop = Arc::clone(&gone);
    let count = Arc::clone(&passed);
    thread::spawn(move || for stream in listener.incoming().flatten() {
        if stop.load(Ordering::SeqCst) { continue; }
        let (keys, stop, ports, count) = (Arc::clone(&keys), Arc::clone(&stop), ports.clone(), Arc::clone(&count));
        thread::spawn(move || {
            let Ok(mut c) = Channel::accept(stream, &keys.secret, None) else { return };
            let Ok((Message::Forward { to }, _)) = read_frame(&mut c) else { return };
            write_frame(&mut c, &Message::Ack, &[]).unwrap();
            let other = TcpStream::connect(("127.0.0.1", ports[&to])).unwrap();
            let _ = amny::node::forward::pipe(Box::new(c), Box::new(other), || {
                if count.fetch_add(1, Ordering::SeqCst) > 50 { stop.store(true, Ordering::SeqCst); }
                !stop.load(Ordering::SeqCst)
            });
        });
    });

    let sent = send(&a, &b).unwrap();
    assert!(gone.load(Ordering::SeqCst), "it should have been used");
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    introduce(&[&b, &h1, &h2, &h3]);
    a.node.shutdown();
    assert_eq!(collect(&b, &a).expect("should be waiting").seen_by, 0);
}

#[test]
fn only_a_few_nodes_ever_get_a_connection_from_us() {
    let nodes = ["fa", "fb", "f1", "f2", "f3", "f4", "f5", "f6"].map(spawn);
    introduce(&nodes.iter().collect::<Vec<_>>());
    let [a, b, others @ ..] = &nodes;
    for round in 1..=4u64 {
        let src = a.dir.join("f.bin");
        fs::write(&src, vec![round as u8; 200_000]).unwrap();
        assert_eq!(send_file(&a.node, &a.keys.secret, &b.key(), &src, round, &mut noop).unwrap().seen_by, 0);
        assert!(receive_next(&b.node, &b.keys.secret, &a.key(), round, &b.dir.join("received"), None, &mut noop).unwrap().file().is_some());
        assert_eq!(a.node.middles().len(), 1, "the sender needs only one");
        assert!(b.node.middles().len() <= 2, "and the receiver a second one, for what the first one holds");
    }
    // If one stops working, another takes its place.
    let first = a.node.middles()[0].clone();
    if let Some(gone) = others.iter().find(|t| t.key() == first) { gone.node.shutdown(); } else { b.node.shutdown(); }
    let sent = send(a, &nodes[2]).unwrap();
    assert_eq!(sent.seen_by, 0);
}

fn ask(m: &T, to: &str) -> (Channel, Message) {
    let mut c = Channel::connect(dial("127.0.0.1", m.node.port, 3).unwrap(), &KeyPair::generate().secret, Some(&m.key()), None).unwrap();
    write_frame(&mut c, &Message::Forward { to: to.to_string() }, &[]).unwrap();
    let (reply, _) = read_frame(&mut c).unwrap();
    (c, reply)
}

#[test]
fn a_node_only_connects_others_to_nodes_it_uses() {
    let [m, h, unchecked, silent] = ["pm", "ph", "pu", "ps"].map(spawn);
    knows(&m, h.key(), h.node.port);
    m.node.table.lock().unwrap().learn(NodeEntry::new(unchecked.key(), "127.0.0.1".into(), unchecked.node.port));
    knows(&m, silent.key(), silent.node.port);
    m.node.table.lock().unwrap().mark_failed(&silent.key());

    for to in [unchecked.key(), silent.key(), m.key(), KeyPair::generate().public_key_hex(), "127.0.0.1:22".into(), String::new()] {
        let (mut c, reply) = ask(&m, &to);
        assert!(matches!(reply, Message::Error { .. }), "should not connect to '{}'", to);
        // It is still an ordinary connection.
        write_frame(&mut c, &Message::Get { position: "00".repeat(32) }, &[]).unwrap();
        assert!(matches!(read_frame(&mut c), Ok((Message::NotFound, _))));
    }
    assert!(matches!(ask(&m, &h.key()).1, Message::Ack));
}

#[test]
fn a_node_passes_a_limited_number_along_and_recovers() {
    let [m, h] = ["lm", "lh"].map(spawn);
    knows(&m, h.key(), h.node.port);
    let open: Vec<_> = (0..MAX_FORWARDS).map(|_| ask(&m, &h.key())).collect();
    assert!(open.iter().all(|(_, reply)| matches!(reply, Message::Ack)));
    assert!(matches!(ask(&m, &h.key()).1, Message::Busy));
    drop(open);
    let mut free = false;
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        free = matches!(ask(&m, &h.key()).1, Message::Ack);
        if free { break; }
    }
    assert!(free, "closed connections should make room");
}

#[test]
fn it_works_in_a_network_with_a_password() {
    let [a, b, m, h] = ["wa", "wb", "wm", "wh"].map(spawn);
    for t in [&a, &b, &m, &h] { t.node.set_join_password(Some("correct horse battery")).unwrap(); }
    introduce(&[&m, &h]);
    let mut traps = Vec::new();
    for who in [&a, &b] {
        knows(who, m.key(), m.node.port);
        traps.push(knows_by_trap(who, &h));
    }
    let sent = send(&a, &b).unwrap();
    assert_eq!(h.stored(), 10);
    // m keeps copies too, as there are so few nodes. h could not be reached to pass them along.
    assert!(sent.min_remote_replicas >= 1);
    a.node.shutdown();
    assert!(collect(&b, &a).is_some());

    // A connection that is being passed along ends when the password changes.
    let password = amny::network::password::JoinPassword::new("correct horse battery").unwrap();
    let mut c = Channel::connect(dial("127.0.0.1", m.node.port, 3).unwrap(), &KeyPair::generate().secret, None, Some(&password)).unwrap();
    write_frame(&mut c, &Message::Forward { to: h.key() }, &[]).unwrap();
    assert!(matches!(read_frame(&mut c), Ok((Message::Ack, _))));
    let mut inner = Channel::connect(c, &KeyPair::generate().secret, Some(&h.key()), Some(&password)).unwrap();
    let get = Message::Get { position: "00".repeat(32) };
    write_frame(&mut inner, &get, &[]).unwrap();
    assert!(matches!(read_frame(&mut inner), Ok((Message::NotFound, _))));
    m.node.set_join_password(Some("another good password")).unwrap();
    let _ = write_frame(&mut inner, &get, &[]);
    assert!(read_frame(&mut inner).is_err());
}

#[test]
fn it_works_through_a_relay() {
    let relay = start_relay(Keypair::generate_ed25519(), "127.0.0.1".parse().unwrap(), 0, 1 << 30).unwrap();
    let [a, b, m, h] = ["ya", "yb", "ym", "yh"].map(|name| {
        let t = spawn(name);
        t.node.set_relay(Some(relay.clone())).unwrap();
        t.node.enable_p2p().unwrap();
        assert!(t.node.p2p().unwrap().home.wait_for_relay(Duration::from_secs(10)));
        t
    });
    let through = m.node.p2p().unwrap().home.relayed_address().unwrap();
    for t in [&a, &b, &h] { t.node.join(&through).unwrap(); }
    for _ in 0..3 { for t in [&a, &b, &m, &h] { t.node.gossip_once(); } }
    assert!([&a, &b, &m, &h].iter().all(|t| t.node.node_count() == 3));

    let sent = send(&a, &b).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    // Passing things along must not show the identity a node uses for its own files.
    for t in [&b, &m, &h] {
        for other in [&b, &m, &h] {
            let used = t.node.p2p().unwrap().away.is_direct(&other.node.p2p().unwrap().home.addresses());
            assert_eq!(used, None);
        }
    }
    a.node.shutdown();
    assert_eq!(collect(&b, &a).expect("should be waiting").seen_by, 0);
}
