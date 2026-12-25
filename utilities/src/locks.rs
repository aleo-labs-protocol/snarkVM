// Copyright (c) 2019-2026 Provable Inc.
// This file is part of the snarkVM library.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:

// http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The lock types that snarkVM uses.
//!
//! These are `parking_lot`'s locks and guards. Under `--cfg locktick` they are `locktick`'s
//! wrappers, which record where each lock is created and acquired. The `locktick-` cargo aliases
//! in `.cargo/config.toml`, such as `cargo locktick-clippy`, set the cfg.
//!
//! `clippy.toml` disallows the `parking_lot` and `locktick` lock types everywhere else, and
//! `tokio::sync`'s locks everywhere, since snarkVM has no async locks.
//!
//! A build with `debug_assertions` and without `--cfg locktick`, such as the one of `cargo test`,
//! counts the guards of these locks that each thread holds, and [`assert_no_lock_held`] panics on
//! a thread that holds one. The `cfg_*` macros of [`crate::parallel`], [`ExecutionPool::execute_all`]
//! and [`execute_with_max_available_threads`] call it before they hand work to `rayon`. A thread
//! that waits for `rayon` while it holds a lock can deadlock: the `rayon` workers that it waits
//! for, or the tasks that it runs itself while it waits, can wait for that lock. In that build,
//! these locks are `lock_api` locks over a raw lock that wraps the one of `parking_lot`. They have
//! only the methods of `lock_api::Mutex` and `lock_api::RwLock` for a plain raw lock: no
//! upgradable, recursive, fair or timed locking, and no `Condvar`.
//!
//! A crate that uses snarkVM can count its own locks in the same per-thread count by using these
//! types, so that a `rayon` call inside snarkVM also catches a lock that the caller holds.
//!
//! Hazards of the check:
//! - It sees only the `rayon` entries listed above. A direct call of a `rayon` method or function
//!   escapes it, and so do `std::sync` locks.
//! - It runs where the parallel iterator is made, or where a `cfg_reduce*` macro consumes it. An
//!   iterator that is made before a lock is taken and consumed with a plain `rayon` method while the
//!   lock is held escapes it.
//! - A `rayon` worker that holds a guard and waits for `rayon` can run another queued task. A check
//!   in that task counts the guard of the outer one, and the panic names the inner site.
//! - The count is per OS thread. A runtime that runs several logical threads on one OS thread,
//!   such as `shuttle`, shares the count among them.
//!
//! [`ExecutionPool::execute_all`]: crate::ExecutionPool::execute_all
//! [`execute_with_max_available_threads`]: crate::execute_with_max_available_threads

#![allow(clippy::disallowed_types)]

#[cfg(all(locktick, target_arch = "wasm32", target_os = "unknown"))]
compile_error!(
    "`--cfg locktick` is unsupported on wasm32-unknown-unknown, where locktick's calls to `Instant::now` panic"
);

/// The module whose guards the locks of `backend` hand out, wrapped or not.
#[cfg(all(debug_assertions, not(locktick)))]
use counted as guards;
#[cfg(not(all(debug_assertions, not(locktick))))]
use parking_lot as guards;

#[cfg(not(locktick))]
use guards as backend;
#[cfg(locktick)]
use locktick::parking_lot as backend;

#[cfg(not(locktick))]
type Guard<G> = G;
#[cfg(locktick)]
type Guard<G> = locktick::LockGuard<G>;

/// A mutual exclusion lock.
pub type Mutex<T> = backend::Mutex<T>;

/// A reader-writer lock.
pub type RwLock<T> = backend::RwLock<T>;

/// The guard that [`Mutex::lock`] returns.
pub type MutexGuard<'a, T> = Guard<guards::MutexGuard<'a, T>>;

/// The guard that [`RwLock::read`] returns.
pub type RwLockReadGuard<'a, T> = Guard<guards::RwLockReadGuard<'a, T>>;

/// The guard that [`RwLock::write`] returns.
pub type RwLockWriteGuard<'a, T> = Guard<guards::RwLockWriteGuard<'a, T>>;

/// Panics if the current thread holds a guard of one of these locks.
///
/// Call it before code that waits for `rayon`. It does nothing in a build that does not count the
/// guards: a release build, or one with `--cfg locktick`.
#[track_caller]
#[inline]
pub fn assert_no_lock_held() {
    #[cfg(all(debug_assertions, not(locktick)))]
    {
        let held = counted::held_guards();
        assert!(
            held == 0,
            "this thread enters `rayon` while it holds {held} guard(s) of `snarkvm_utilities::locks`, which can \
             deadlock: a `rayon` worker that this thread waits for can wait for one of these locks"
        );
    }
}

/// `parking_lot` locks that count, per thread, the guards that the thread holds.
///
/// The guards are not `Send`, so a guard is released on the thread that took it, and a
/// thread-local count stays exact. Hazard: a guard passed to `std::mem::forget`, or one that
/// `leak` or a `force_unlock` method bypasses, stays counted, or is not counted, for the rest of
/// the life of the thread.
#[cfg(all(debug_assertions, not(locktick)))]
mod counted {
    use parking_lot::lock_api::{self, GuardNoSend};
    use std::cell::Cell;

    thread_local! {
        static HELD_GUARDS: Cell<usize> = const { Cell::new(0) };
    }

    fn acquired() {
        HELD_GUARDS.with(|held| held.set(held.get() + 1));
    }

    fn released() {
        HELD_GUARDS.with(|held| held.set(held.get().checked_sub(1).expect("the count of held guards went below zero")));
    }

    /// Returns the number of guards of these locks that the current thread holds.
    pub(super) fn held_guards() -> usize {
        HELD_GUARDS.with(Cell::get)
    }

    pub struct RawMutex(parking_lot::RawMutex);

    // SAFETY: every method forwards to `parking_lot::RawMutex`, which upholds the contract.
    unsafe impl lock_api::RawMutex for RawMutex {
        type GuardMarker = GuardNoSend;

        const INIT: Self = Self(<parking_lot::RawMutex as lock_api::RawMutex>::INIT);

        fn lock(&self) {
            lock_api::RawMutex::lock(&self.0);
            acquired();
        }

        fn try_lock(&self) -> bool {
            let locked = lock_api::RawMutex::try_lock(&self.0);
            if locked {
                acquired();
            }
            locked
        }

        unsafe fn unlock(&self) {
            released();
            // SAFETY: the caller holds the lock, as `lock_api::RawMutex::unlock` requires.
            unsafe { lock_api::RawMutex::unlock(&self.0) }
        }

        fn is_locked(&self) -> bool {
            lock_api::RawMutex::is_locked(&self.0)
        }
    }

    pub struct RawRwLock(parking_lot::RawRwLock);

    // SAFETY: every method forwards to `parking_lot::RawRwLock`, which upholds the contract.
    unsafe impl lock_api::RawRwLock for RawRwLock {
        type GuardMarker = GuardNoSend;

        const INIT: Self = Self(<parking_lot::RawRwLock as lock_api::RawRwLock>::INIT);

        fn lock_shared(&self) {
            lock_api::RawRwLock::lock_shared(&self.0);
            acquired();
        }

        fn try_lock_shared(&self) -> bool {
            let locked = lock_api::RawRwLock::try_lock_shared(&self.0);
            if locked {
                acquired();
            }
            locked
        }

        unsafe fn unlock_shared(&self) {
            released();
            // SAFETY: the caller holds a shared lock, as `lock_api::RawRwLock::unlock_shared` requires.
            unsafe { lock_api::RawRwLock::unlock_shared(&self.0) }
        }

        fn lock_exclusive(&self) {
            lock_api::RawRwLock::lock_exclusive(&self.0);
            acquired();
        }

        fn try_lock_exclusive(&self) -> bool {
            let locked = lock_api::RawRwLock::try_lock_exclusive(&self.0);
            if locked {
                acquired();
            }
            locked
        }

        unsafe fn unlock_exclusive(&self) {
            released();
            // SAFETY: the caller holds the exclusive lock, as `lock_api::RawRwLock::unlock_exclusive`
            // requires.
            unsafe { lock_api::RawRwLock::unlock_exclusive(&self.0) }
        }

        fn is_locked(&self) -> bool {
            lock_api::RawRwLock::is_locked(&self.0)
        }

        fn is_locked_exclusive(&self) -> bool {
            lock_api::RawRwLock::is_locked_exclusive(&self.0)
        }
    }

    pub type Mutex<T> = lock_api::Mutex<RawMutex, T>;
    pub type RwLock<T> = lock_api::RwLock<RawRwLock, T>;
    pub type MutexGuard<'a, T> = lock_api::MutexGuard<'a, RawMutex, T>;
    pub type RwLockReadGuard<'a, T> = lock_api::RwLockReadGuard<'a, RawRwLock, T>;
    pub type RwLockWriteGuard<'a, T> = lock_api::RwLockWriteGuard<'a, RawRwLock, T>;
}

#[cfg(all(test, debug_assertions, not(locktick)))]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "holds 1 guard(s)")]
    fn mutex_guard_is_counted() {
        let mutex = Mutex::new(());
        let _guard = mutex.lock();
        assert_no_lock_held();
    }

    #[test]
    #[should_panic(expected = "holds 2 guard(s)")]
    fn read_and_write_guards_are_counted() {
        let (first, second) = (RwLock::new(()), RwLock::new(()));
        let _read = first.read();
        let _write = second.write();
        assert_no_lock_held();
    }

    #[test]
    fn released_guards_are_not_counted() {
        let (mutex, rwlock) = (Mutex::new(()), RwLock::new(()));
        drop(mutex.lock());
        drop((rwlock.read(), rwlock.read()));
        drop(rwlock.write());
        assert_no_lock_held();
    }

    #[test]
    fn guards_of_other_threads_and_failed_attempts_are_not_counted() {
        let (mutex, rwlock) = (Mutex::new(()), RwLock::new(()));
        let _guard = mutex.lock();
        let _write = rwlock.write();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(mutex.try_lock().is_none());
                assert!(rwlock.try_read().is_none());
                assert!(rwlock.try_write().is_none());
                assert_no_lock_held();
            });
        });
    }

    #[test]
    #[should_panic(expected = "holds 1 guard(s)")]
    fn rayon_macro_asserts() {
        use rayon::prelude::*;
        let values = RwLock::new(vec![1u8, 2, 3]);
        let guard = values.read();
        let _sum: u32 = crate::cfg_iter!(*guard).map(|v| u32::from(*v)).sum();
    }

    #[test]
    #[should_panic(expected = "holds 1 guard(s)")]
    fn execute_with_max_available_threads_asserts() {
        let mutex = Mutex::new(());
        let _guard = mutex.lock();
        crate::execute_with_max_available_threads(|| ());
    }
}
