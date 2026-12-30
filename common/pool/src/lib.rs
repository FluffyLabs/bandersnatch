//! Shared bounded Rayon sub-pool cache for `@typeberry/native` crates.
//!
//! Capped calls (`max_threads = Some(cap)`) never initialize or fall back to Rayon's
//! global thread pool: they clamp `target` against `std::thread::available_parallelism()`
//! and reuse up to [`MAX_CACHED_POOLS`] MRU-cached sub-pools.

use std::sync::{Arc, Mutex, OnceLock};

/// Maximum number of distinct bounded Rayon sub-pools retained per cache.
pub const MAX_CACHED_POOLS: usize = 4;

/// Bounded MRU cache of Rayon thread pools keyed by thread count.
pub struct PoolCache {
    entries: Vec<(usize, Arc<rayon::ThreadPool>)>,
    max_entries: usize,
    thread_prefix: &'static str,
}

impl PoolCache {
    /// Create a new cache with the given capacity and worker thread name prefix.
    pub fn new(max_entries: usize, thread_prefix: &'static str) -> Self {
        Self {
            entries: Vec::new(),
            max_entries,
            thread_prefix,
        }
    }

    /// Return a cached pool of `threads` workers, or build and insert one (evicting the LRU entry).
    pub fn get_or_create(&mut self, threads: usize) -> Option<Arc<rayon::ThreadPool>> {
        if let Some(pos) = self.entries.iter().position(|(size, _)| *size == threads) {
            let entry = self.entries.remove(pos);
            let pool = Arc::clone(&entry.1);
            self.entries.insert(0, entry);
            return Some(pool);
        }

        let prefix = self.thread_prefix;
        let built = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(move |idx| format!("{prefix}-{threads}-{idx}"))
            .build()
            .ok()?;
        let pool = Arc::new(built);
        self.entries.insert(0, (threads, Arc::clone(&pool)));
        if self.entries.len() > self.max_entries {
            self.entries.pop();
        }
        Some(pool)
    }

    /// Number of currently cached thread pools.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no pools are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Cached pool sizes in MRU-to-LRU order.
    pub fn sizes(&self) -> Vec<usize> {
        self.entries.iter().map(|(size, _)| *size).collect()
    }
}

/// Static-friendly wrapper around [`PoolCache`].
pub struct BoundedPoolCache {
    thread_prefix: &'static str,
    cache: OnceLock<Mutex<PoolCache>>,
}

impl BoundedPoolCache {
    /// Construct a lazily-initialized bounded pool cache for use in a `static`.
    pub const fn new(thread_prefix: &'static str) -> Self {
        Self {
            thread_prefix,
            cache: OnceLock::new(),
        }
    }

    fn get_or_create_pool(&self, threads: usize) -> Option<Arc<rayon::ThreadPool>> {
        let cache = self
            .cache
            .get_or_init(|| Mutex::new(PoolCache::new(MAX_CACHED_POOLS, self.thread_prefix)));
        let mut pools = cache.lock().ok()?;
        pools.get_or_create(threads)
    }

    /// Execute `f` with a boolean indicating whether parallel Rayon execution should be used.
    ///
    /// - When `max_threads` is `None`, runs on Rayon's shared global pool (`use_parallel = true`).
    /// - When `max_threads` is `Some(cap)`, never initializes or reads the global Rayon pool
    ///   on the normal path: clamps `target` to `std::thread::available_parallelism()` and
    ///   installs into a cached sub-pool of size `target` (including `target == 1`, keeping
    ///   nested Rayon tasks inside dependencies confined to the cap). If building the sub-pool
    ///   fails, `f(false)` disables outer parallelism on the caller thread (note: dependencies
    ///   with internal Rayon calls may still touch the global pool on that rare error path).
    pub fn run_in_pool<R: Send>(
        &self,
        max_threads: Option<usize>,
        f: impl FnOnce(bool) -> R + Send,
    ) -> R {
        if let Some(cap) = max_threads {
            let host_threads = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            let target = cap.min(host_threads).max(1);
            return match self.get_or_create_pool(target) {
                Some(pool) => pool.install(|| f(true)),
                None => f(false),
            };
        }
        f(true)
    }

    /// Like [`Self::run_in_pool`], but skips spawning a 1-thread sub-pool when `target <= 1`
    /// and invokes `f(false)` directly on the caller thread. Suitable when `f` has no nested
    /// Rayon parallelism when `use_parallel == false`.
    pub fn run_in_pool_or_sequential<R: Send>(
        &self,
        max_threads: Option<usize>,
        f: impl FnOnce(bool) -> R + Send,
    ) -> R {
        if let Some(cap) = max_threads {
            let host_threads = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1);
            let target = cap.min(host_threads).max(1);
            if target <= 1 {
                return f(false);
            }
            return match self.get_or_create_pool(target) {
                Some(pool) => pool.install(|| f(true)),
                None => f(false),
            };
        }
        f(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_bound_cached_rayon_pools_with_lru_eviction() {
        let mut cache = PoolCache::new(MAX_CACHED_POOLS, "test");
        assert!(cache.is_empty());

        for size in 1..=(MAX_CACHED_POOLS + 2) {
            assert!(cache.get_or_create(size).is_some());
            assert!(cache.len() <= MAX_CACHED_POOLS);
        }

        let before = cache.sizes();
        assert_eq!(before.len(), MAX_CACHED_POOLS);
        let lru_size = *before.last().unwrap();
        assert!(cache.get_or_create(lru_size).is_some());
        let after = cache.sizes();
        assert_eq!(after.len(), MAX_CACHED_POOLS);
        assert_eq!(after[0], lru_size);
    }

    #[test]
    fn should_execute_capped_and_uncapped_work() {
        static CACHE: BoundedPoolCache = BoundedPoolCache::new("unit");

        let seq_1 = CACHE.run_in_pool_or_sequential(Some(1), |use_parallel| use_parallel);
        assert!(!seq_1);

        // Zero cap clamps safely to 1 without panicking.
        let seq_0 = CACHE.run_in_pool_or_sequential(Some(0), |use_parallel| use_parallel);
        assert!(!seq_0);

        let confined_1 = CACHE.run_in_pool(Some(1), |use_parallel| {
            assert!(use_parallel);
            assert_eq!(rayon::current_num_threads(), 1);
            let name = std::thread::current().name().unwrap_or("").to_string();
            (rayon::current_num_threads(), name)
        });
        assert_eq!(confined_1.0, 1);
        assert!(
            confined_1.1.starts_with("unit-1-"),
            "expected named sub-pool thread, got {}",
            confined_1.1
        );

        let confined_0 = CACHE.run_in_pool(Some(0), |use_parallel| {
            assert!(use_parallel);
            rayon::current_num_threads()
        });
        assert_eq!(confined_0, 1);

        // Oversized cap clamps to available_parallelism() rather than attempting to spawn usize::MAX threads.
        let host = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let clamped_max = CACHE.run_in_pool(Some(usize::MAX), |use_parallel| {
            assert!(use_parallel);
            rayon::current_num_threads()
        });
        assert_eq!(clamped_max, host);

        if host >= 2 {
            let (used_par, threads, name) =
                CACHE.run_in_pool_or_sequential(Some(2), |use_parallel| {
                    let name = std::thread::current().name().unwrap_or("").to_string();
                    (use_parallel, rayon::current_num_threads(), name)
                });
            assert!(used_par);
            assert_eq!(threads, 2);
            assert!(
                name.starts_with("unit-2-"),
                "expected named sub-pool thread, got {name}"
            );
        }

        let uncapped = CACHE.run_in_pool(None, |use_parallel| {
            assert!(use_parallel);
            rayon::current_num_threads()
        });
        assert!(uncapped >= 1);
    }

    #[test]
    fn should_handle_concurrent_pool_requests_across_evicting_caps() {
        use std::sync::{Arc, Barrier};

        static CONCURRENT_CACHE: BoundedPoolCache = BoundedPoolCache::new("conc");
        let caps = [1usize, 2, 3, 4, 5, 6];
        let barrier = Arc::new(Barrier::new(caps.len() * 2));

        std::thread::scope(|s| {
            for i in 0..(caps.len() * 2) {
                let barrier = Arc::clone(&barrier);
                let cap = caps[i % caps.len()];
                s.spawn(move || {
                    barrier.wait();
                    let threads = CONCURRENT_CACHE.run_in_pool(Some(cap), |use_parallel| {
                        assert!(use_parallel);
                        rayon::current_num_threads()
                    });
                    assert!(threads >= 1 && threads <= cap);
                });
            }
        });
    }
}
