//! Limited room for connections, shared fairly between the places they come from.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::network::channel::Stop;
use crate::network::nodes::Origin;

/// Room for a number of connections. When it is full, a newcomer may get the place of
/// - one that has not been used for a while, or else
/// - the newest one of the network that has the most, if the newcomer's has fewer, or else
/// - the same within the newcomer's own network, between its addresses.
///
/// So whoever takes every place from one address does not keep others out.
pub struct Places {
    limit: usize,
    idle: Duration,
    held: Mutex<Vec<Arc<Held>>>,
}

struct Held {
    network: String,
    address: String,
    used: Mutex<Instant>,
    lost: AtomicBool,
    stop: Stop,
}

/// A place somebody has. Dropping it frees it.
pub struct Place {
    places: Arc<Places>,
    held: Arc<Held>,
}

impl Places {
    pub fn new(limit: usize, idle: Duration) -> Arc<Places> {
        Arc::new(Places { limit, idle, held: Mutex::default() })
    }

    /// `stop` ends the connection if it has to give up its place later. None if there is no room.
    pub fn take(self: &Arc<Self>, from: &Origin, stop: Stop) -> Option<Place> {
        let new = Arc::new(Held {
            network: from.network(), address: from.address(),
            used: Mutex::new(Instant::now()), lost: AtomicBool::new(false), stop,
        });
        let mut held = self.held.lock().unwrap();
        if held.len() >= self.limit {
            let loser = self.who_gives_up(&held, &new)?;
            let loser = held.remove(loser);
            loser.lost.store(true, Ordering::SeqCst);
            (loser.stop)();
        }
        held.push(Arc::clone(&new));
        Some(Place { places: Arc::clone(self), held: new })
    }

    /// `held` is in order of arrival.
    fn who_gives_up(&self, held: &[Arc<Held>], new: &Held) -> Option<usize> {
        let used = |h: &Held| *h.used.lock().unwrap();
        let oldest = (0..held.len()).min_by_key(|&i| used(&held[i]))?;
        if used(&held[oldest]).elapsed() >= self.idle { return Some(oldest); }

        let network = largest(held.iter().map(|h| h.network.as_str()), &new.network).unwrap_or(&new.network);
        let within = || held.iter().filter(|h| h.network == network).map(|h| h.address.as_str());
        // From another network, any address will do. Within our own, it must have more than we do.
        let newcomer = if network == new.network { new.address.as_str() } else { "" };
        let address = largest(within(), newcomer).or_else(|| (network != new.network).then(|| within().next_back()).flatten())?;
        held.iter().rposition(|h| h.network == network && h.address == address)
    }
}

/// The name that has the most, if it has so many more than `own` that it should share.
fn largest<'a>(names: impl Iterator<Item = &'a str>, own: &str) -> Option<&'a str> {
    let mut sizes: HashMap<&str, usize> = HashMap::new();
    for name in names { *sizes.entry(name).or_default() += 1; }
    let mine = sizes.get(own).copied().unwrap_or(0);
    sizes.into_iter().max_by_key(|&(name, size)| (size, name)).filter(|(_, size)| *size > mine + 1).map(|(name, _)| name)
}

impl Place {
    /// Says that the connection is in use. False if it has lost its place.
    pub fn in_use(&self) -> bool {
        *self.held.used.lock().unwrap() = Instant::now();
        !self.held.lost.load(Ordering::SeqCst)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.held.lock().unwrap().retain(|h| !Arc::ptr_eq(h, &self.held));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct Room { places: Arc<Places>, stopped: Arc<AtomicUsize> }

    impl Room {
        fn new(limit: usize, idle: Duration) -> Room { Room { places: Places::new(limit, idle), stopped: Arc::default() } }
        fn from(&self, ip: &str) -> Option<Place> { self.relayed(ip, None) }
        fn relayed(&self, ip: &str, who: Option<&str>) -> Option<Place> {
            let stopped = Arc::clone(&self.stopped);
            let from = Origin { ip: Some(ip.parse().unwrap()), relayed: who.map(str::to_string) };
            self.places.take(&from, Arc::new(move || { stopped.fetch_add(1, Ordering::SeqCst); }))
        }
        fn stopped(&self) -> usize { self.stopped.load(Ordering::SeqCst) }
    }

    const LONG: Duration = Duration::from_secs(1000);

    #[test]
    fn whoever_takes_every_place_shares_with_others_but_not_with_itself() {
        let room = Room::new(8, LONG);
        let first = room.from("9.9.9.9").unwrap();
        let greedy: Vec<Place> = (0..7).map(|_| room.from("6.6.6.6").unwrap()).collect();
        assert!(room.from("6.6.6.6").is_none());
        assert_eq!(room.stopped(), 0);

        let others: Vec<Place> = (0..3).map(|_| room.from("7.7.7.7").unwrap()).collect();
        assert_eq!(room.stopped(), 3);
        assert!(first.in_use() && others.iter().all(Place::in_use));
        assert_eq!(greedy.iter().map(Place::in_use).collect::<Vec<_>>(), [true, true, true, true, false, false, false], "the newest go");
        assert!(room.from("7.7.7.7").is_none(), "4 and 3 is fair enough");
    }

    #[test]
    fn addresses_in_one_network_share_too() {
        let room = Room::new(6, LONG);
        let greedy: Vec<Place> = (0..6).map(|_| room.from("6.6.6.6").unwrap()).collect();
        assert!(room.from("6.6.6.7").is_some());
        assert_eq!(greedy.iter().filter(|p| p.in_use()).count(), 5);

        // Behind one relay, everybody has its address.
        let room = Room::new(6, LONG);
        let greedy: Vec<Place> = (0..6).map(|_| room.relayed("5.5.5.5", Some("x")).unwrap()).collect();
        let other = room.relayed("5.5.5.5", Some("y")).unwrap();
        assert!(other.in_use() && room.relayed("5.5.5.5", Some("x")).is_none());
        assert_eq!(greedy.iter().filter(|p| p.in_use()).count(), 5);
    }

    #[test]
    fn many_addresses_in_one_network_do_not_keep_another_network_out() {
        let room = Room::new(8, LONG);
        let greedy: Vec<Place> = (0..8).map(|i| room.from(&format!("6.6.6.{i}")).unwrap()).collect();
        assert!(room.from("7.7.7.7").is_some());
        assert_eq!(greedy.iter().filter(|p| p.in_use()).count(), 7);
    }

    #[test]
    fn an_unused_place_goes_first_and_a_free_one_costs_nobody_anything() {
        let room = Room::new(3, Duration::from_millis(80));
        let [a, b, c] = [0; 3].map(|_| room.from("6.6.6.6").unwrap());
        assert!(room.from("6.6.6.6").is_none());
        std::thread::sleep(Duration::from_millis(100));
        assert!(a.in_use() && c.in_use());
        let d = room.from("6.6.6.6").expect("b has not been used");
        assert_eq!((a.in_use(), b.in_use(), c.in_use(), d.in_use()), (true, false, true, true));
        drop(b);
        assert!(room.from("6.6.6.6").is_none(), "its place was already gone");
        drop(a);
        assert!(room.from("6.6.6.6").is_some());
        assert_eq!(room.stopped(), 1);
    }
}
