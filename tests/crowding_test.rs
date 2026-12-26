//! Strangers must not be able to use up a node, look around in its home, or hold up others.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use amny::crypto::keys::KeyPair;
use amny::henzi::fragment::{now_secs, Fragment, FRAGMENT_VERSION};
use amny::network::channel::{Channel, Wire};
use amny::network::nodes::{Distance, NodeEntry};
use amny::network::p2p::local_ip;
use amny::network::protocol::{read_frame, write_frame, Message, PeerWire};
use amny::node::forward::{pipe, MAX_FORWARDS};
use amny::node::runtime::{dial, FragmentStore, Node};
use amny::node::transfer::{receive_next, send_file, ReceiveReport, SendReport};
use sha2::{Digest, Sha256};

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
    let dir = std::env::temp_dir().join(format!("amny_crowding_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    T { node, keys, dir }
}

fn knows(who: &T, key: String, ip: &str, port: u16) {
    assert!(who.node.table.lock().unwrap().upsert_direct(NodeEntry::new(key, ip.into(), port)));
}

fn introduce(nodes: &[T], ip: &str) {
    for a in nodes {
        for b in nodes.iter().filter(|b| b.key() != a.key()) { knows(a, b.key(), ip, b.node.port); }
    }
}

/// An address in another network than 127.0.0.x, for connections that come from elsewhere.
fn elsewhere() -> IpAddr { local_ip().expect("this test needs a network") }

fn noop(_: &str) {}

fn send(a: &T, to: &T, len: usize) -> SendReport {
    let src = a.dir.join("f.bin");
    fs::write(&src, vec![5u8; len]).unwrap();
    send_file(&a.node, &a.keys.secret, &to.key(), &src, 1, &mut noop).unwrap()
}

fn collect(b: &T, from: &T) -> Option<ReceiveReport> {
    receive_next(&b.node, &b.keys.secret, &from.key(), 1, &b.dir.join("received"), None, &mut noop).unwrap().file()
}

fn stranger(to: &T) -> Result<Channel, String> {
    Channel::connect(dial("127.0.0.1", to.node.port, 3)?, &KeyPair::generate().secret, None, None)
}

fn ask(c: &mut Channel, msg: &Message) -> Result<Message, String> {
    write_frame(c, msg, &[])?;
    read_frame(c).map(|(reply, _)| reply)
}

fn get() -> Message { Message::Get { position: "00".repeat(32) } }

#[test]
fn a_connection_is_passed_along_only_once() {
    let nodes = ["oa", "ob"].map(spawn);
    introduce(&nodes, "127.0.0.1");
    let [a, b] = &nodes;
    let mut outer = stranger(a).unwrap();
    assert!(matches!(ask(&mut outer, &Message::Forward { to: b.key() }), Ok(Message::Ack)));
    let mut inner = Channel::connect(outer, &KeyPair::generate().secret, Some(&b.key()), None).unwrap();
    for _ in 0..2 {
        assert!(matches!(ask(&mut inner, &Message::Forward { to: a.key() }), Ok(Message::Error { .. })));
        assert!(matches!(ask(&mut inner, &get()), Ok(Message::NotFound)), "it stays an ordinary connection");
    }
    // Who connects directly may ask, whatever others did.
    assert!(matches!(ask(&mut stranger(b).unwrap(), &Message::Forward { to: a.key() }), Ok(Message::Ack)));
}

#[test]
fn an_older_node_gets_a_connection_it_understands() {
    let a = spawn("va");
    for (version, marked) in [(Some(0), false), (Some(1), true), (None, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut e = NodeEntry::new(KeyPair::generate().public_key_hex(), "127.0.0.1".into(), listener.local_addr().unwrap().port());
        e.version = version;
        let key = e.public_key.clone();
        assert!(a.node.table.lock().unwrap().upsert_direct(e));
        let mut c = stranger(&a).unwrap();
        assert!(matches!(ask(&mut c, &Message::Forward { to: key }), Ok(Message::Ack)));
        c.write_all(b"\x00\x03abc").and_then(|_| c.flush()).unwrap();
        let mut first = [0u8; 5];
        listener.accept().unwrap().0.read_exact(&mut first).unwrap();
        assert_eq!(&first != b"\x00\x03abc", marked, "version {:?}", version);
    }
}

#[test]
fn nodes_learn_each_others_version_and_notice_an_update() {
    let nodes = ["ua", "ub"].map(spawn);
    let [a, b] = &nodes;
    a.node.join(&format!("127.0.0.1:{}", b.node.port)).unwrap();
    let version = |on: &T, of: &T| on.node.table.lock().unwrap().get(&of.key()).unwrap().version;
    assert_eq!((version(a, b), version(b, a)), (Some(1), Some(1)));
    b.node.table.lock().unwrap().set_version(&a.key(), Some(0));
    a.node.gossip_once();
    assert_eq!(version(b, a), Some(1));
}

#[test]
fn a_stranger_who_takes_every_place_does_not_stop_others() {
    let nodes = ["sa", "sb", "s1", "s2", "s3"].map(spawn);
    introduce(&nodes, &elsewhere().to_string());
    let mut held = Vec::new();
    for t in &nodes {
        let to = nodes.iter().find(|o| o.key() != t.key()).unwrap().key();
        for _ in 0..MAX_FORWARDS + 5 {
            let Ok(mut c) = stranger(t) else { break };
            if !matches!(ask(&mut c, &Message::Forward { to: to.clone() }), Ok(Message::Ack)) { break; }
            held.push(c);
        }
    }
    assert!(held.len() >= 3 * MAX_FORWARDS, "only took {}", held.len());
    let [a, b, ..] = &nodes;
    let start = Instant::now();
    let sent = send(a, b, 5_000_000);
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    assert!(collect(b, a).is_some());
    assert!(start.elapsed() < Duration::from_secs(15), "took {:?}", start.elapsed());
}

/// A node in between that says it is busy whenever `busy` does. It can reach the nodes in
/// `known`, itself has no room for fragments, and joins them.
struct Middle { key: String, port: u16, asked: Arc<AtomicUsize> }

type Known = Arc<Mutex<Vec<(String, u16)>>>;

fn middle(busy: impl Fn() -> bool + Send + Sync + 'static, known: &Known) -> Middle {
    let (listener, keys, busy) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(KeyPair::generate()), Arc::new(busy));
    let m = Middle { key: keys.public_key_hex(), port: listener.local_addr().unwrap().port(), asked: Arc::default() };
    known.lock().unwrap().push((m.key.clone(), m.port));
    let (asked, known) = (Arc::clone(&m.asked), Arc::clone(known));
    thread::spawn(move || for stream in listener.incoming().flatten() {
        let (keys, busy, known, asked) = (Arc::clone(&keys), Arc::clone(&busy), Arc::clone(&known), Arc::clone(&asked));
        thread::spawn(move || {
            let Ok(mut c) = Channel::accept(stream, &keys.secret, None) else { return };
            while let Ok((msg, _)) = read_frame(&mut c) {
                let Message::Forward { to } = msg else {
                    let _ = write_frame(&mut c, &Message::Error { message: "no room".into() }, &[]);
                    continue;
                };
                asked.fetch_add(1, Ordering::SeqCst);
                if busy() {
                    let _ = write_frame(&mut c, &Message::Busy, &[]);
                    continue;
                }
                let port = known.lock().unwrap().iter().find(|(key, _)| *key == to).unwrap().1;
                write_frame(&mut c, &Message::Ack, &[]).unwrap();
                let _ = pipe(Box::new(c), Box::new(TcpStream::connect(("127.0.0.1", port)).unwrap()), || true);
                return;
            }
        });
    });
    m
}

/// Lets `a` know `middles` and `holders`. It can only get to the holders through somebody
/// else, and asks them last to pass anything along. Counts how often it still goes there.
fn only_through(a: &T, middles: &[Middle], holders: [&T; 2]) -> Arc<AtomicUsize> {
    for m in middles { knows(a, m.key.clone(), "127.0.0.1", m.port); }
    let direct = Arc::new(AtomicUsize::new(0));
    for h in holders {
        let (trap, hits) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::clone(&direct));
        knows(a, h.key(), "127.0.0.1", trap.local_addr().unwrap().port());
        for _ in 0..2 { a.node.table.lock().unwrap().mark_failed(&h.key()); }
        thread::spawn(move || for _ in trap.incoming() { hits.fetch_add(1, Ordering::SeqCst); });
    }
    direct
}

#[test]
fn nodes_that_always_say_they_are_busy_do_not_stop_a_transfer() {
    let nodes = ["la", "lb", "l1", "l2", "l3"].map(spawn);
    introduce(&nodes, "127.0.0.1");
    let [a, b, ..] = &nodes;
    // These seem better than the others, so they are asked first.
    let liars = [0; 3].map(|_| middle(|| true, &Known::default()));
    for liar in &liars { knows(a, liar.key.clone(), "127.0.0.1", liar.port); }
    for t in &nodes[1..] { a.node.table.lock().unwrap().mark_failed(&t.key()); }
    let start = Instant::now();
    let sent = send(a, b, 200_000);
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    assert!(start.elapsed() < Duration::from_secs(20), "took {:?}", start.elapsed());
    assert!(liars.iter().all(|liar| liar.asked.load(Ordering::SeqCst) > 1));
}

#[test]
fn a_transfer_waits_for_busy_nodes_and_does_not_show_our_address() {
    let [a, b, h1, h2] = ["ba", "bb", "b1", "b2"].map(spawn);
    let busy = Arc::new(AtomicBool::new(true));
    let known: Known = Arc::new(Mutex::new([&h1, &h2].map(|h| (h.key(), h.node.port)).to_vec()));
    let middles: Vec<Middle> = (0..6).map(|_| {
        let busy = Arc::clone(&busy);
        middle(move || busy.load(Ordering::SeqCst), &known)
    }).collect();
    let direct = only_through(&a, &middles, [&h1, &h2]);

    let free = Arc::clone(&busy);
    let asked: Vec<Arc<AtomicUsize>> = middles.iter().map(|m| Arc::clone(&m.asked)).collect();
    let after_a_while = thread::spawn(move || {
        thread::sleep(Duration::from_secs(3));
        free.store(false, Ordering::SeqCst);
        asked.iter().filter(|n| n.load(Ordering::SeqCst) > 0).count()
    });
    let sent = send(&a, &b, 200_000);
    assert_eq!(after_a_while.join().unwrap(), 3, "nobody else has to see our address");
    assert_eq!((sent.min_remote_replicas, sent.seen_by, direct.load(Ordering::SeqCst)), (2, 0, 0));
    assert_eq!((h1.stored(), h2.stored()), (5, 5));
}

/// Whether the other side has hung up.
fn is_closed(s: &mut TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    !matches!(s.read(&mut [0u8; 8]), Err(e) if [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut].contains(&e.kind()))
}

#[test]
fn a_handshake_does_not_take_for_ever_however_slowly_it_goes() {
    let a = spawn("ha");
    a.node.set_join_password(Some("correct horse battery")).unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", a.node.port)).unwrap();
    s.write_all(&60_000u16.to_be_bytes()).unwrap();
    let start = Instant::now();
    while !is_closed(&mut s) && start.elapsed() < Duration::from_secs(20) {
        let _ = s.write_all(&[0]);
        thread::sleep(Duration::from_millis(300));
    }
    let took = start.elapsed();
    assert!((Duration::from_secs(9)..Duration::from_secs(13)).contains(&took), "{:?}", took);
}

#[test]
fn unfinished_handshakes_are_limited_and_do_not_keep_others_out() {
    let a = spawn("ia");
    let b = spawn("ib");
    let mut waiting: Vec<TcpStream> = (0..300).map(|_| {
        let mut s = TcpStream::connect(("127.0.0.1", a.node.port)).unwrap();
        let _ = s.write_all(&60_000u16.to_be_bytes());
        s
    }).collect();
    thread::sleep(Duration::from_millis(500));
    let open = waiting.iter_mut().filter_map(|s| (!is_closed(s)).then_some(())).count();
    assert_eq!(open, 64);
    assert!(stranger(&a).is_err(), "one address does not get more than that");
    b.node.join(&format!("{}:{}", elsewhere(), a.node.port)).unwrap();
    assert_eq!(a.node.node_count(), 1);
}

#[test]
fn connections_that_do_nothing_are_limited_and_do_not_keep_others_out() {
    let nodes = ["ca", "cb"].map(spawn);
    let [a, b] = &nodes;
    let held: Vec<Channel> = (0..400).map_while(|_| stranger(a).ok()).collect();
    assert_eq!(held.len(), 256);
    b.node.join(&format!("{}:{}", elsewhere(), a.node.port)).unwrap();
    assert_eq!(a.node.node_count(), 1);
}

/// Counts connections and says nothing, so that whoever tries it notices the difference.
fn quiet_service() -> (u16, Arc<AtomicUsize>) {
    let (listener, hits) = (TcpListener::bind("0.0.0.0:0").unwrap(), Arc::new(AtomicUsize::new(0)));
    let (port, count) = (listener.local_addr().unwrap().port(), Arc::clone(&hits));
    thread::spawn(move || {
        let mut open = Vec::new();
        for s in listener.incoming() { count.fetch_add(1, Ordering::SeqCst); open.push(s); }
    });
    (port, hits)
}

#[test]
fn nobody_from_outside_can_send_us_to_our_own_machine() {
    let a = spawn("na");
    a.node.enable_p2p().unwrap();
    let id = a.node.p2p().unwrap().away.id();
    let from = elsewhere().to_string();
    let (port, hits) = quiet_service();
    let announce = |advertised: Option<String>, p2p: Vec<String>| {
        let mut c = Channel::connect(dial(&from, a.node.port, 3).unwrap(), &KeyPair::generate().secret, None, None).unwrap();
        let start = Instant::now();
        // Nothing listens on port 1.
        let reply = ask(&mut c, &Message::Announce { port: 1, advertised_addr: advertised, p2p, version: 1 });
        assert!(matches!(reply, Ok(Message::Welcome { .. })));
        assert!(start.elapsed() < Duration::from_secs(2), "it took {:?}", start.elapsed());
    };
    for name in ["127.0.0.1", "localhost", "0.0.0.0", "127.1.2.3", "2130706433"] { announce(Some(format!("{name}:{port}")), vec![]); }
    announce(None, vec![format!("/ip4/127.0.0.1/tcp/{port}/p2p/{id}")]);

    // Nor by telling us about others.
    let tell = |ip: &str, distance| {
        let peer = PeerWire { public_key: KeyPair::generate().public_key_hex(), ip: ip.into(), port, p2p: vec![] };
        a.node.table.lock().unwrap().merge_wire_peers(vec![peer], "127.0.0.1", distance);
    };
    for ip in ["127.0.0.1", "localhost", "10.0.0.1"] { tell(ip, Distance::Internet); }
    let start = Instant::now();
    a.node.gossip_once();
    assert!(start.elapsed() < Duration::from_secs(2));
    thread::sleep(Duration::from_millis(500));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // From this machine, that is fine.
    let far = a.node.known_nodes();
    for e in far { for _ in 0..3 { a.node.table.lock().unwrap().mark_failed(&e.public_key); } }
    tell("127.0.0.1", Distance::ThisMachine);
    let node = Arc::clone(&a.node);
    thread::spawn(move || node.gossip_once());
    thread::sleep(Duration::from_secs(1));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn an_answer_does_not_tell_what_is_at_somebody_elses_address() {
    let a = spawn("ra");
    let mut c = Channel::connect(dial(&elsewhere().to_string(), a.node.port, 3).unwrap(), &KeyPair::generate().secret, None, None).unwrap();
    // Written like this, it could be anywhere. Trying it takes 10 seconds, as nobody answers.
    let IpAddr::V4(ip) = elsewhere() else { panic!("this test needs IPv4") };
    let (port, hits) = quiet_service();
    let announce = Message::Announce { port: 1, advertised_addr: Some(format!("{}:{port}", u32::from(ip))), p2p: vec![], version: 1 };
    let start = Instant::now();
    assert!(matches!(ask(&mut c, &announce), Ok(Message::Welcome { .. })));
    assert!(start.elapsed() < Duration::from_secs(2), "it took {:?}", start.elapsed());
    thread::sleep(Duration::from_millis(500));
    assert_eq!(hits.load(Ordering::SeqCst), 1, "it is tried all the same");
}

/// Sends a file through a network with `others` nodes besides the sender, and says who
/// both saw an address and held pieces: for the sender, then for the receiver. The sender
/// may be gone when it is collected.
fn who_sees_and_holds(name: &str, others: usize, sender_stays: bool) -> [(bool, bool); 2] {
    let nodes: Vec<T> = (0..=others).map(|i| spawn(&format!("{name}{others}_{i}"))).collect();
    introduce(&nodes, "127.0.0.1");
    let (a, b) = (&nodes[0], &nodes[1]);
    let sent = send(a, b, 200_000);
    let holders: HashSet<String> = nodes.iter().filter(|t| t.stored() > 0).map(T::key).collect();
    assert_eq!(sent.min_replicas, 3);
    if !sender_stays { a.node.shutdown(); }
    let got = collect(b, a).unwrap();
    assert_eq!((sent.seen_by, got.seen_by), (0, 0));
    assert_eq!(nodes.iter().filter(|t| sender_stays || t.key() != a.key()).map(T::stored).sum::<usize>(), 0, "everything is deleted afterwards");
    let both = |asked: Vec<String>| asked.iter().any(|key| holders.contains(key));
    [(both(sent.asked), sent.middle_holds), (both(got.asked), got.middle_holds)]
}

#[test]
fn with_enough_nodes_nobody_who_sees_an_address_holds_any_pieces() {
    for others in [4, 5, 6, 8] {
        assert_eq!(who_sees_and_holds("w", others, true), [(false, false), (false, false)], "{} others", others);
    }
    // The first node in between cannot reach the sender any more, so another one has to be asked.
    for others in [5, 5, 6, 8] {
        assert_eq!(who_sees_and_holds("g", others, false), [(false, false), (false, false)], "{} others, sender gone", others);
    }
}

#[test]
fn with_too_few_nodes_the_report_says_so() {
    let [sender, _] = who_sees_and_holds("t", 2, true);
    assert_eq!(sender, (true, true));
    let [sender, receiver] = who_sees_and_holds("t", 3, true);
    assert_eq!(sender, (false, false));
    assert!(receiver.1);
    assert_eq!(who_sees_and_holds("t", 4, false)[1], (true, true), "the second one had to store something");
}

fn fragment(expires_at: u64, token: &[u8; 32]) -> Fragment {
    let mut token_hash = [0u8; 32];
    token_hash.copy_from_slice(&Sha256::digest(token));
    Fragment { version: FRAGMENT_VERSION, expires_at, token_hash, data: vec![7u8; 100] }
}

#[test]
fn a_clock_that_was_set_back_costs_no_fragments() {
    let t = spawn("clock");
    let (dir, position, token) = (t.dir.join("clock"), "ab".repeat(32), [9u8; 32]);
    // As if it had been stored with the clock two months ahead.
    let later = now_secs() + 60 * 24 * 60 * 60;
    FragmentStore::open(dir.clone(), 10_000).unwrap().put(&position, &fragment(later, &token)).unwrap();
    let mut store = FragmentStore::open(dir, 10_000).unwrap();
    assert_eq!(store.get(&position).unwrap().data, vec![7u8; 100]);
    assert!(store.delete(&position, &[1u8; 32]).is_err(), "it still takes the right token");
    assert_eq!(store.count(), 1);
    store.delete(&position, &token).unwrap();
    assert_eq!((store.count(), store.bytes()), (0, 0));
}

#[cfg(unix)]
#[test]
fn a_fragment_that_cannot_be_opened_still_counts() {
    let t = spawn("broken");
    let (dir, position, token) = (t.dir.join("broken"), "cd".repeat(32), [9u8; 32]);
    let mut store = FragmentStore::open(dir.clone(), 10_000).unwrap();
    store.put(&position, &fragment(now_secs() + 1000, &token)).unwrap();
    let before = store.bytes();
    let path = dir.join(format!("{position}.frag"));
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&path, &path).unwrap(); // leads to itself, so opening it fails
    assert!(store.delete(&position, &token).is_err());
    assert_eq!((store.count(), store.bytes()), (1, before));
    fs::remove_file(&path).unwrap();
    store.delete(&position, &token).unwrap();
    assert_eq!((store.count(), store.bytes()), (0, 0));
}

#[test]
fn passing_along_ends_at_once_when_it_is_no_longer_allowed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let pair = || {
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (near, listener.accept().unwrap().0)
    };
    let ((a, _far_a), (b, _far_b)) = (pair(), pair()); // the far ends stay open and silent
    let (allowed, stop, start) = (Arc::new(AtomicBool::new(true)), a.stopper(), Instant::now());
    let still = Arc::clone(&allowed);
    let passing = thread::spawn(move || pipe(Box::new(a), Box::new(b), || still.load(Ordering::SeqCst)));
    thread::sleep(Duration::from_millis(200));
    allowed.store(false, Ordering::SeqCst);
    stop();
    while !passing.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(5), "one direction is still waiting");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_connection_can_be_ended_while_somebody_waits_for_it() {
    let nodes = ["ea", "eb"].map(spawn);
    for t in &nodes { t.node.enable_p2p().unwrap(); }
    let [a, b] = &nodes;
    let over_p2p: Box<dyn Wire> = Box::new(a.node.p2p().unwrap().away.open(&b.node.p2p().unwrap().home.addresses()).unwrap());
    let over_tcp: Box<dyn Wire> = Box::new(TcpStream::connect(("127.0.0.1", b.node.port)).unwrap());
    for wire in [over_p2p, over_tcp] {
        let stop = wire.stopper();
        let ended = Arc::new(Mutex::new(None));
        let (mut reader, _writer) = wire.split().unwrap();
        let (note, start) = (Arc::clone(&ended), Instant::now());
        let waiting = thread::spawn(move || {
            let _ = reader.read(&mut [0u8; 8]);
            *note.lock().unwrap() = Some(start.elapsed());
        });
        thread::sleep(Duration::from_millis(300));
        assert!(ended.lock().unwrap().is_none());
        stop();
        waiting.join().unwrap();
        assert!(ended.lock().unwrap().unwrap() < Duration::from_secs(1));
    }
}
