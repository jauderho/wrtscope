//! Work on many items at the same time, with the results in the order of the items.

use std::panic::resume_unwind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// More threads give nothing for a site of normal size.
const MOST_THREADS: usize = 16;

/// `work` on each item. The calling thread works too, so this also ends when no thread starts.
pub fn map<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    map_at_most(MOST_THREADS, items, work)
}

/// As `map`, on at most `most` items at the same time.
pub fn map_at_most<T: Sync, R: Send>(
    most: usize,
    items: &[T],
    work: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let run = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(index) else {
                return done;
            };
            done.push((index, work(item)));
        }
    };
    let cores = thread::available_parallelism().map_or(1, usize::from);
    let threads = cores.min(most).min(items.len());
    let mut all = thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads)
            .map_while(|_| thread::Builder::new().spawn_scoped(scope, run).ok())
            .collect();
        let mut all = run();
        for helper in helpers {
            all.extend(helper.join().unwrap_or_else(|panic| resume_unwind(panic)));
        }
        all
    });
    all.sort_unstable_by_key(|(index, _)| *index);
    all.into_iter().map(|(_, result)| result).collect()
}

/// Frees `value` without a wait. Many small parts, as in a snapshot, take long to free.
pub fn discard<T: Send + 'static>(value: T) {
    // Without a thread, the value is freed here.
    let _ = thread::Builder::new().spawn(move || drop(value));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_results_have_the_order_of_the_items() {
        let items: Vec<u64> = (0..500).collect();
        // The first items take the longest.
        let slow = |n: &u64| {
            thread::sleep(std::time::Duration::from_micros(500 - n));
            n * 2
        };
        let expected: Vec<u64> = items.iter().map(|n| n * 2).collect();
        assert_eq!(map(&items, slow), expected);
        assert_eq!(map(&[7], |n| n + 1), [8]);
        assert!(map(&[], |n: &u64| *n).is_empty());
        let busy = AtomicUsize::new(0);
        let most = map_at_most(2, &items[..50], |_| {
            let now = busy.fetch_add(1, Ordering::SeqCst) + 1;
            thread::sleep(std::time::Duration::from_micros(200));
            busy.fetch_sub(1, Ordering::SeqCst);
            now
        });
        assert!(most.iter().all(|now| *now <= 2));
    }

    #[test]
    #[should_panic(expected = "stop here")]
    fn a_panic_is_not_lost() {
        map(&[1, 2, 3, 4], |n| assert!(*n != 3, "stop here"));
    }
}
