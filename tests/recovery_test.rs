//! What people see and can do when something went wrong: outdated keys, nodes that are
//! offline, and sends that were interrupted.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;

use amny::crypto::keys::KeyPair;
use amny::henzi::fragment::derive_position;
use amny::henzi::trace::HenziTrace;
use amny::crypto::keys::SharedSecret;
use amny::node::explain::{key_note, nothing_found};
use amny::node::runtime::Node;
use amny::node::transfer::{receive_next, send_file, send_next, ReceiveReport, Received, SendReport, Sequences};

const MB: usize = 1024 * 1024;

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

impl T {
    fn key(&self) -> String { self.keys.public_key_hex() }
    fn numbers(&self) -> PathBuf { self.dir.join("sequences.json") }

    /// Starts from what is on disk, like a program that was just started.
    fn send(&self, to: &str, file: &PathBuf, progress: &mut dyn FnMut(&str)) -> Result<SendReport, String> {
        let mut sequences = Sequences::load(&self.numbers(), &self.key());
        send_next(&self.node, &self.keys.secret, to, file, &mut sequences, &self.numbers(), progress)
    }

    fn sent(&self, to: &T) -> u64 { Sequences::load(&self.numbers(), &self.key()).get(&to.key()).sent }

    fn receive(&self, from: &str, first: u64) -> Result<Received, String> {
        receive_next(&self.node, &self.keys.secret, from, first, &self.dir.join("received"), None, &mut |_| {})
    }

    fn file(&self, name: &str, len: usize, seed: u32) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, (0..len as u32).map(|i| (i.wrapping_add(seed).wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()).unwrap();
        path
    }

    fn stored(&self) -> usize { self.node.status_line().0 }
}

fn spawn(name: &str) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_recovery_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    T { node, keys, dir }
}

fn pair(name: &str) -> (T, T) {
    let (a, b) = (spawn(&format!("{}_a", name)), spawn(&format!("{}_b", name)));
    a.node.join(&format!("127.0.0.1:{}", b.node.port)).unwrap();
    (a, b)
}

fn same(got: &ReceiveReport, sent: &PathBuf) -> bool { fs::read(&got.saved_to).unwrap() == fs::read(sent).unwrap() }

/// Sends a file but stops dead after `chunks` chunks, with no chance to clean up.
fn interrupted_send(a: &T, to: &T, file: &PathBuf, chunks: usize) {
    let mut left = chunks;
    let stopped = catch_unwind(AssertUnwindSafe(|| {
        a.send(&to.key(), file, &mut |_| { left -= 1; if left == 0 { panic!("pretending to be killed") } })
    }));
    assert!(stopped.is_err());
}

#[test]
fn an_outdated_key_is_pointed_out() {
    let (a, b) = pair("key");
    let old = KeyPair::generate().public_key_hex();
    a.send(&b.key(), &a.file("f", 50_000, 1), &mut |_| {}).unwrap();

    let Received::Nothing { unreachable, .. } = b.receive(&old, 1).unwrap() else { panic!("the old key cannot find it") };
    let text = nothing_found("ann", &old, &b.key(), &b.node.known_nodes(), &unreachable, 0);
    assert!(text.contains("add ann <key>"), "{}", text);
    assert!(text.contains(&b.key()), "ann may have an old key for us too: {}", text);
    assert!(!text.contains("did not answer"), "{}", text);

    // Before sending, too. And no false alarm when the key is right.
    assert!(key_note("bob", &old, &a.node.known_nodes()).is_some());
    assert!(key_note("bob", &b.key(), &a.node.known_nodes()).is_none());
    assert!(!nothing_found("ann", &a.key(), &b.key(), &b.node.known_nodes(), &[], 0).contains("add ann"));
    assert!(b.receive(&a.key(), 1).unwrap().file().is_some());
}

#[test]
fn offline_nodes_are_named_when_nothing_is_found() {
    let (a, c) = pair("off");
    let b = spawn("off_receiver");
    a.send(&b.key(), &a.file("f", 50_000, 1), &mut |_| {}).unwrap();
    b.node.join(&format!("127.0.0.1:{}", c.node.port)).unwrap();
    a.node.shutdown();
    c.node.shutdown();
    std::thread::sleep(std::time::Duration::from_millis(300));

    let Received::Nothing { unreachable, .. } = b.receive(&a.key(), 1).unwrap() else { panic!("nobody is online") };
    let mut expected = vec![a.key(), c.key()];
    expected.sort();
    assert_eq!(unreachable, expected);
    let text = nothing_found("ann", &a.key(), &b.key(), &b.node.known_nodes(), &unreachable, 0);
    assert!(text.contains("2 of 2 other nodes did not answer"), "{}", text);
    assert!(text.contains(&a.key()[..12]) && text.contains(&c.key()[..12]), "{}", text);
}

#[test]
fn a_node_that_knows_nobody_says_so() {
    let b = spawn("alone");
    let from = KeyPair::generate().public_key_hex();
    let Received::Nothing { unreachable, .. } = b.receive(&from, 1).unwrap() else { panic!() };
    assert!(nothing_found("ann", &from, &b.key(), &b.node.known_nodes(), &unreachable, 0).contains("knows no other nodes"));
}

#[test]
fn a_file_can_be_sent_again_after_the_first_attempt_was_killed() {
    let (a, b) = pair("kill");
    let (first, second) = (a.file("one", 9 * MB, 1), a.file("two", 5 * MB, 2));

    interrupted_send(&a, &b, &first, 1); // one of three chunks is out
    assert_eq!((a.stored(), b.stored()), (5, 5));

    let report = a.send(&b.key(), &second, &mut |_| {}).unwrap();
    assert_eq!((a.stored(), b.stored()), (report.fragments, report.fragments), "nothing is left of the first");

    let got = b.receive(&a.key(), 1).unwrap().file().expect("the second file is complete");
    assert!(same(&got, &second));
    assert_eq!((a.stored(), b.stored()), (0, 0));
}

#[test]
fn a_new_file_is_found_even_if_the_killed_send_was_already_collected() {
    let (a, b) = pair("late");
    let (first, second) = (a.file("one", 50_000, 1), a.file("two", 60_000, 2));

    interrupted_send(&a, &b, &first, 1); // all of it is out, but the sender does not know
    let got = b.receive(&a.key(), 1).unwrap().file().expect("the first file is complete");
    assert!(same(&got, &first));

    a.send(&b.key(), &second, &mut |_| {}).unwrap();
    let got = b.receive(&a.key(), got.sequence + 1).unwrap().file().expect("the second must not reuse the number");
    assert!(same(&got, &second));
}

#[test]
fn a_half_stored_first_chunk_does_not_block_the_next_file() {
    let (a, b) = pair("half");
    interrupted_send(&a, &b, &a.file("one", 50_000, 1), 1);
    let shared = SharedSecret::derive(&b.keys.secret, &a.keys.public);
    let id = HenziTrace::derive_file_id(shared.as_bytes(), &a.key(), 1);
    for i in 2..5 {
        let name = format!("{}.frag", derive_position(shared.as_bytes(), &id, 0, i));
        for t in [&a, &b] { fs::remove_file(t.dir.join("fragments").join(&name)).unwrap(); }
    }
    assert!(b.receive(&a.key(), 1).is_err(), "two fragments of five are not enough");

    let second = a.file("two", 60_000, 2);
    a.send(&b.key(), &second, &mut |_| {}).unwrap();
    assert!(same(&b.receive(&a.key(), 1).unwrap().file().expect("the leftovers were removed"), &second));
}

#[test]
fn a_send_that_fails_cleanly_does_not_use_up_a_number() {
    let (a, b) = pair("fail");
    assert!(a.send(&b.key(), &a.dir.join("missing"), &mut |_| {}).is_err());
    assert_eq!(a.sent(&b), 0);

    // Both stores fill up partway. Otherwise ten failures would hide every later file.
    let big = a.file("big", 9 * MB, 1);
    for _ in 0..3 {
        let err = a.send(&b.key(), &big, &mut |_| {
            a.node.store.lock().unwrap().set_max_bytes(0);
            b.node.store.lock().unwrap().set_max_bytes(0);
        }).err().expect("there is no room for the second chunk");
        assert!(err.contains("were removed"), "{}", err);
        for t in [&a, &b] { t.node.store.lock().unwrap().set_max_bytes(1 << 30); }
        assert_eq!((a.sent(&b), a.stored(), b.stored()), (0, 0, 0));
    }
    a.send(&b.key(), &big, &mut |_| {}).unwrap();
    assert_eq!(a.sent(&b), 1);
}

#[test]
fn chunks_of_two_different_sends_are_never_combined() {
    let (a, b) = pair("mix");
    let stores = [a.dir.join("fragments"), b.dir.join("fragments")];
    let shared = SharedSecret::derive(&b.keys.secret, &a.keys.public);
    let id = HenziTrace::derive_file_id(shared.as_bytes(), &a.key(), 1);
    let second_chunk: Vec<PathBuf> = (0..5)
        .flat_map(|i| stores.iter().map(move |s| (s, i)))
        .map(|(s, i)| s.join(format!("{}.frag", derive_position(shared.as_bytes(), &id, 1, i))))
        .collect();

    // Same number, same name, same length: only the transfer ID tells them apart.
    let send = |seed| send_file(&a.node, &a.keys.secret, &b.key(), &a.file("f", 5 * MB, seed), 1, &mut |_| {}).unwrap();
    send(1);
    let old: Vec<Vec<u8>> = second_chunk.iter().map(|p| fs::read(p).unwrap()).collect();
    assert!(b.receive(&a.key(), 1).unwrap().file().is_some());
    send(2);
    for (path, bytes) in second_chunk.iter().zip(old) { fs::write(path, bytes).unwrap(); }

    let _ = fs::remove_dir_all(b.dir.join("received"));
    let err = b.receive(&a.key(), 1).err().expect("half of each file is not a file");
    assert!(err.contains("different send attempt"), "{}", err);
    assert_eq!(fs::read_dir(b.dir.join("received")).unwrap().count(), 0, "nothing may be left behind");
}

#[test]
fn numbers_start_over_with_a_new_key_and_only_then() {
    let dir = spawn("numbers").dir;
    let path = dir.join("sequences.json");
    let (me, new_me, contact) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));

    // A file from an older version does not say whose it is.
    fs::write(&path, format!(r#"{{"counters":{{"{}":{{"sent":4,"received":7}}}}}}"#, contact)).unwrap();
    let numbers = Sequences::load(&path, &me);
    assert_eq!((numbers.get(&contact).sent, numbers.get(&contact).received), (4, 7));
    numbers.save(&path).unwrap();

    assert_eq!(Sequences::load(&path, &me).get(&contact).received, 7);
    assert_eq!(Sequences::load(&path, &new_me).get(&contact).received, 0, "the contact counts from one for our new key");
}
