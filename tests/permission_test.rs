//! If no other node can pass us along, the nodes that keep the pieces would see our IP
//! address. That takes a yes from the person behind this node.

use std::fs;
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use amny::crypto::keys::KeyPair;
use amny::network::nodes::NodeEntry;
use amny::node::explain::{nothing_found, skipped_note};
use amny::node::runtime::Node;
use amny::node::transfer::{receive_next, send_next, Received, SendReport, Sequences};

const MB: usize = 1024 * 1024;

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
    /// What the person answers, and how often they were asked.
    yes: Arc<AtomicBool>,
    asked: Arc<AtomicUsize>,
}

impl T {
    fn key(&self) -> String { self.keys.public_key_hex() }
    fn stored(&self) -> usize { self.node.store.lock().unwrap().count() }
    fn asked(&self) -> usize { self.asked.load(Ordering::SeqCst) }
    fn says_yes(&self, yes: bool) { self.yes.store(yes, Ordering::SeqCst); }
    fn numbers(&self) -> PathBuf { self.dir.join("sequences.json") }
    fn sent(&self, to: &T) -> u64 { Sequences::load(&self.numbers(), &self.key()).get(&to.key()).sent }

    fn send(&self, to: &T, len: usize, progress: &mut dyn FnMut(&str)) -> Result<SendReport, String> {
        let file = self.dir.join("f.bin");
        fs::write(&file, vec![3u8; len]).unwrap();
        let mut sequences = Sequences::load(&self.numbers(), &self.key());
        send_next(&self.node, &self.keys.secret, &to.key(), &file, &mut sequences, &self.numbers(), progress)
    }

    fn collect(&self, from: &T) -> Result<Received, String> {
        receive_next(&self.node, &self.keys.secret, &from.key(), 1, &self.dir.join("received"), None, &mut |_| {})
    }
}

impl Drop for T {
    fn drop(&mut self) {
        self.node.shutdown();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn spawn(name: &str) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_permission_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    let t = T { node, keys, dir, yes: Arc::default(), asked: Arc::default() };
    let (yes, asked) = (Arc::clone(&t.yes), Arc::clone(&t.asked));
    t.node.ask_before_being_seen(move || {
        asked.fetch_add(1, Ordering::SeqCst);
        yes.load(Ordering::SeqCst)
    });
    t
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
fn trap() -> (u16, Arc<AtomicUsize>) {
    let (listener, hits) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(AtomicUsize::new(0)));
    let (port, count) = (listener.local_addr().unwrap().port(), Arc::clone(&hits));
    thread::spawn(move || for _ in listener.incoming() { count.fetch_add(1, Ordering::SeqCst); });
    (port, hits)
}

#[test]
fn a_no_means_that_nobody_sees_us_and_nothing_is_sent() {
    let [a, b] = ["na", "nb"].map(spawn);
    let (port, hits) = trap();
    knows(&a, b.key(), port);
    let error = a.send(&b, 5 * MB, &mut |_| {}).err().expect("it must not be sent");
    assert!(error.starts_with("Not sent, because other nodes would have seen your IP address."), "{}", error);
    assert!(error.contains("were removed"), "{}", error);
    assert_eq!(a.asked(), 1, "one answer is enough");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!((a.stored(), a.sent(&b)), (0, 0), "nothing is left, and the number is still free");
}

#[test]
fn a_yes_sends_it_and_the_report_says_who_saw_us() {
    let [a, b] = ["ya", "yb"].map(spawn);
    introduce(&[&a, &b]);
    a.says_yes(true);
    let sent = a.send(&b, 5 * MB, &mut |_| {}).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by, a.asked()), (1, 1, 1));
}

#[test]
fn without_anyone_to_ask_the_answer_is_no() {
    let [a, b] = ["wa", "wb"].map(spawn);
    let silent = Node::start(&KeyPair::generate(), 0, a.dir.join("silent")).unwrap();
    let (port, hits) = trap();
    assert!(silent.table.lock().unwrap().upsert_direct(NodeEntry::new(b.key(), "127.0.0.1".into(), port)));
    let file = a.dir.join("f.bin");
    fs::write(&file, [1u8; 1000]).unwrap();
    let secret = KeyPair::generate().secret;
    assert!(amny::node::transfer::send_file(&silent, &secret, &b.key(), &file, 1, &mut |_| {}).is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    silent.shutdown();
}

#[test]
fn collecting_asks_too_and_a_no_loses_nothing() {
    let [a, b, c] = ["ca", "cb", "cc"].map(spawn);
    // b and c do not know each other when the file is sent, so b holds none of it.
    introduce(&[&a, &c]);
    a.says_yes(true);
    a.send(&b, 1000, &mut |_| {}).unwrap();
    knows(&b, c.key(), c.node.port);
    let before = c.stored();
    assert!(before > 0);

    let Ok(Received::Nothing { unreachable, skipped }) = b.collect(&a) else { panic!("b said no") };
    assert_eq!((unreachable.len(), skipped, b.asked(), c.stored()), (0, 1, 1, before));
    let text = nothing_found("ann", &a.key(), &b.key(), &b.node.known_nodes(), &unreachable, skipped);
    assert!(text.contains("1 other node was not asked, because it would have seen your IP address."), "{}", text);
    assert!(!text.contains("did not answer"), "{}", text);

    b.says_yes(true);
    let got = b.collect(&a).unwrap().file().expect("it is still waiting");
    assert_eq!((got.seen_by, b.asked(), c.stored()), (1, 2, 0));
}

#[test]
fn nobody_is_asked_while_other_nodes_can_pass_us_along() {
    let nodes = ["pa", "pb", "pc", "pd"].map(spawn);
    let [a, b, c, d] = &nodes;
    introduce(&[a, b, c, d]);
    let sent = a.send(b, 5 * MB, &mut |_| {}).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    assert!(b.collect(a).unwrap().file().is_some());
    // Nobody can reach this one any more. That is no reason to go there ourselves.
    c.node.shutdown();
    thread::sleep(Duration::from_millis(300));
    let sent = a.send(b, 1000, &mut |_| {}).unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (2, 0));
    let got = receive_next(&b.node, &b.keys.secret, &a.key(), 2, &b.dir.join("received"), None, &mut |_| {}).unwrap();
    assert_eq!(got.file().unwrap().seen_by, 0);
    assert_eq!((a.asked(), b.asked()), (0, 0));
}

/// Sends two chunks, and after the first one the only other node that could pass a along is gone.
fn helper_leaves_halfway(name: &str, yes: bool) -> (Result<SendReport, String>, T, T) {
    let [a, b, c] = ["a", "b", "c"].map(|n| spawn(&format!("{name}{n}")));
    introduce(&[&a, &b, &c]);
    a.says_yes(yes);
    let sent = a.send(&b, 5 * MB, &mut |step| {
        // It is then in a network of its own, which also ends what it passes along.
        if step.contains("chunk 1/") { c.node.set_join_password(Some("correct horse battery")).unwrap(); }
    });
    assert_eq!(a.asked(), 1);
    (sent, a, b)
}

#[test]
fn when_the_helper_leaves_halfway_we_are_asked_then() {
    let (sent, _a, b) = helper_leaves_halfway("hy", true);
    let sent = sent.unwrap();
    assert_eq!((sent.min_remote_replicas, sent.seen_by), (1, 1));
    assert_eq!(b.stored(), 10);

    let (sent, a, b) = helper_leaves_halfway("hn", false);
    let error = sent.err().expect("the rest must not be sent");
    assert!(error.starts_with("Not sent, because other nodes would have seen your IP address."), "{}", error);
    assert!(error.contains("expire within 3 days"), "{}", error);
    assert_eq!(b.stored(), 5, "the second chunk never got there, and the first cannot be deleted");
    assert_eq!(a.stored(), 0);
    assert_eq!(a.sent(&b), 1, "what is left has this number, so the next file gets another one");
}

#[test]
fn pieces_at_a_node_we_leave_out_are_not_called_removed() {
    let [a, b, c] = ["la", "lb", "lc"].map(spawn);
    introduce(&[&a, &b, &c]);
    let error = a.send(&b, 5 * MB, &mut |step| {
        if !step.contains("chunk 1/") { return; }
        // The helper is gone, and we no longer know it. So b is the only one left to ask.
        c.node.set_join_password(Some("correct horse battery")).unwrap();
        for _ in 0..3 { a.node.table.lock().unwrap().mark_failed(&c.key()); }
        assert_eq!(a.node.node_count(), 1);
    }).err().expect("the rest must not be sent");
    assert_eq!((a.asked(), b.stored()), (1, 5));
    assert!(error.contains("Fragments left on other nodes expire within 3 days."), "{}", error);
    assert!(!error.contains("removed") && !error.contains("did not answer"), "{}", error);
    assert_eq!(a.sent(&b), 1, "what is left has this number, so the next file gets another one");
}

#[test]
fn a_no_also_counts_for_what_an_interrupted_send_left() {
    let [a, b] = ["ia", "ib"].map(spawn);
    introduce(&[&a, &b]);
    a.says_yes(true);
    let killed = catch_unwind(AssertUnwindSafe(|| a.send(&b, 5 * MB, &mut |_| panic!("pretending to be killed"))));
    assert!(killed.is_err());
    assert_eq!((a.stored(), b.stored()), (5, 5));

    // Now b is at an address where we would notice a connection.
    let (port, hits) = trap();
    knows(&a, b.key(), port);
    a.says_yes(false);
    assert!(a.send(&b, 1000, &mut |_| {}).is_err());
    assert_eq!((hits.load(Ordering::SeqCst), a.stored(), b.stored()), (0, 0, 5));
}

#[test]
fn another_problem_is_not_blamed_on_the_answer() {
    let [a, b] = ["oa", "ob"].map(spawn);
    introduce(&[&a, &b]);
    a.says_yes(true);
    let file = a.dir.join("f.bin");
    let error = a.send(&b, 9 * MB, &mut |step| {
        if step.contains("chunk 1/") { fs::write(&file, [0u8; 10]).unwrap(); }
    }).err().unwrap();
    assert!(error.starts_with("The file changed while it was being sent"), "{}", error);
}

#[test]
fn the_note_fits_one_node_and_several() {
    assert_eq!(skipped_note(0), None);
    assert!(skipped_note(1).unwrap().starts_with("1 other node was not asked, because it would"));
    assert!(skipped_note(2).unwrap().starts_with("2 other nodes were not asked, because they would"));
}
