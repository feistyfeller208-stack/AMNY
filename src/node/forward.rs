//! Passing connections along for other nodes.
//!
//! Whoever stores or fetches fragments does not connect to the nodes that hold them, but
//! asks another node to. So the holders see that node's IP address and not the one of the
//! person behind it. The two ends speak to each other through a channel of their own, so
//! the node in between sees who is connected to whom but not what they say.

use std::io::{self, Read};
use std::thread;
use std::time::Duration;

use crate::network::channel::{Wire, WriteEnd};

/// How many connections a node passes along at once.
pub const MAX_FORWARDS: usize = 64;
/// When there is no room left, one that has not been used for this long gives up its place.
pub const FORWARD_IDLE: Duration = Duration::from_secs(30);

/// Passes everything between `a` and `b` along until one side closes, or `allowed` says no.
/// That is asked whenever something arrives and when a side closes.
pub fn pipe(a: Box<dyn Wire>, b: Box<dyn Wire>, allowed: impl Fn() -> bool + Sync) -> io::Result<()> {
    let stops = [a.stopper(), b.stopper()];
    let (a_in, a_out) = a.split()?;
    let (b_in, b_out) = b.split()?;
    let one_way = |from, to| {
        copy(from, to, &allowed);
        // Otherwise the other direction may still have something to say.
        if !allowed() { stops.iter().for_each(|stop| stop()); }
    };
    thread::scope(|threads| {
        threads.spawn(|| one_way(a_in, b_out));
        one_way(b_in, a_out);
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
