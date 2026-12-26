//! Passing connections along for other nodes.
//!
//! Whoever stores or fetches fragments does not connect to the nodes that hold them, but
//! asks another node to. So the holders see that node's IP address and not the one of the
//! person behind it. The two ends speak to each other through a channel of their own, so
//! the node in between sees who is connected to whom but not what they say.

use std::io::{self, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::network::channel::{Wire, WriteEnd};

/// How many connections a node passes along at once.
pub const MAX_FORWARDS: usize = 64;

#[derive(Default)]
pub struct Slots(AtomicUsize);

pub struct Slot<'a>(&'a AtomicUsize);

impl Slots {
    /// None if all are taken. Dropping a slot frees it.
    pub fn take(&self) -> Option<Slot<'_>> {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < MAX_FORWARDS).then_some(n + 1))
            .ok()
            .map(|_| Slot(&self.0))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Passes everything between `a` and `b` along until one side closes, or `allowed` says no.
pub fn pipe(a: Box<dyn Wire>, b: Box<dyn Wire>, allowed: impl Fn() -> bool + Sync) -> io::Result<()> {
    let (a_in, a_out) = a.split()?;
    let (b_in, b_out) = b.split()?;
    thread::scope(|threads| {
        threads.spawn(|| copy(a_in, b_out, &allowed));
        copy(b_in, a_out, &allowed);
    });
    Ok(())
}

fn copy(mut from: Box<dyn Read + Send>, mut to: Box<dyn WriteEnd>, allowed: &impl Fn() -> bool) {
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(n @ 1..) = from.read(&mut buf) {
        if !allowed() || to.write_all(&buf[..n]).and_then(|_| to.flush()).is_err() { break; }
    }
    to.close();
}
