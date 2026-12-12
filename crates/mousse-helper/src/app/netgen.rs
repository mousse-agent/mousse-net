//! The network generation (`direct-status`): a counter bumped on every
//! network change, so a direct try that began before one says nothing
//! after it. The check and the bump both happen under the lock that guards
//! the app's queue, so once `net.changed` is queued no result of an older
//! generation can follow it.

use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Mutex;

/// The generation counter. It is read freely, but changed and checked
/// for publishing only while the queue's lock is held.
#[derive(Default)]
pub struct NetGen(AtomicU64);

impl NetGen {
    /// The generation now.
    pub fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    /// With `held` (the queue's lock guard), start a new generation.
    pub fn bump<G>(&self, _held: &mut G) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    /// With `held`, whether a result from generation `at` may be published.
    pub fn current<G>(&self, _held: &G, at: u64) -> bool {
        self.now() == at
    }
}

/// [`NetGen::current`] then `push`, under `queue`'s lock: what
/// `Shared::event_at` does, kept generic for the tests.
#[cfg(test)]
fn publish<T>(queue: &Mutex<T>, gen: &NetGen, at: u64, push: impl FnOnce(&mut T)) -> bool {
    let mut held = queue.lock().unwrap();
    if !gen.current(&held, at) {
        return false;
    }
    push(&mut held);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_result_from_before_a_change_is_dropped() {
        let queue = Mutex::new(Vec::<&str>::new());
        let gen = NetGen::default();
        let at = gen.now();
        gen.bump(&mut queue.lock().unwrap());
        assert!(!publish(&queue, &gen, at, |q| q.push("miss")));
        assert!(publish(&queue, &gen, gen.now(), |q| q.push("fresh")));
        assert_eq!(*queue.lock().unwrap(), ["fresh"]);
    }

    /// Racing a change against a result read before it: the queue holds
    /// either the result then `net.changed`, or only `net.changed`, never
    /// the result after it.
    #[test]
    fn a_stale_result_never_follows_the_change() {
        for _ in 0..500 {
            let queue = Arc::new(Mutex::new(Vec::<&str>::new()));
            let gen = Arc::new(NetGen::default());
            let at = gen.now();
            let (q, g) = (queue.clone(), gen.clone());
            let change = std::thread::spawn(move || {
                let mut held = q.lock().unwrap();
                g.bump(&mut held);
                held.push("net.changed");
            });
            publish(&queue, &gen, at, |q| q.push("miss"));
            change.join().unwrap();
            let got = queue.lock().unwrap().clone();
            assert!(
                got == ["miss", "net.changed"] || got == ["net.changed"],
                "{got:?}"
            );
        }
    }
}
