//! Platform abstraction layer — multi-backend (WP0→WP3).
//!
//! Every runtime primitive used by the library core is routed through this
//! module. Two backends:
//!
//! | feature | backend | target |
//! |---|---|---|
//! | `platform-tokio` (default, implies `std`) | tokio + parking_lot | server/desktop |
//! | `platform-embassy` | embassy-time / embassy-sync / critical-section | embedded (ESP32-S3) |
//!
//! Embedded builds use `--no-default-features --features platform-embassy`.
//! Both features can be on at once, e.g., when Cargo unifies features across a
//! workspace that builds a tokio application and an embassy firmware's host
//! tests. That build keeps the tokio types, and each process picks the
//! runtime the stack runs on: tokio, until the process calls
//! [`set_spawn_fn`], which moves the stack's tasks onto the injected spawn
//! function, its timers onto embassy-time, and its dialing and default DNS
//! resolution onto the embassy seams. The public [`spawn`],
//! [`spawn_with_result`], and [`timeout`] keep their tokio signatures and
//! need a tokio runtime. `DialogLayer::do_invite_async` returns an error on
//! the embassy runtime; use `DialogLayer::do_invite_future` there.
//!
//! Deliberate differences:
//! - `spawn` on the embassy backend goes through an **injected function
//!   pointer** (`set_spawn_fn`), implemented by the application (rtcembed)
//!   on top of its executor's task pool — rsipstack does not depend on any
//!   specific executor and therefore stays neutral about the target
//!   chip/arch. Panics when unset (same as tokio without a runtime).
//! - `mpsc::channel(n)` capacity is ignored on the embassy backend
//!   (effectively unbounded); core usage is all low-frequency paths.
//! - `tokio::net` transports (udp/tcp/tls/websocket/stream) exist only in
//!   `platform-tokio` builds (gated since WP1).
//!
//! The select combinators ([`select2`]/[`select3`]) are backend-agnostic;
//! see [`select`].

use core::future::Future;
use core::time::Duration;

#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub mod mpsc;
#[cfg(feature = "platform-tokio")]
pub use tokio::sync::mpsc;
pub mod atomic64;
pub mod net;
#[cfg(any(not(feature = "std"), feature = "platform-embassy"))]
pub mod rng;
pub mod select;
pub mod tls;

pub use select::{select2, select3, Either, Select2, Select3, Which3};

#[cfg(feature = "platform-tokio")]
pub(crate) use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub(crate) type AsyncMutex<T> =
    embassy_sync::mutex::Mutex<embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex, T>;
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub(crate) type AsyncMutexGuard<'a, T> = embassy_sync::mutex::MutexGuard<
    'a,
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    T,
>;

// ── tokio backend ──
#[cfg(feature = "platform-tokio")]
pub type BoundedSender<T> = tokio::sync::mpsc::Sender<T>;
#[cfg(feature = "platform-tokio")]
pub type BoundedReceiver<T> = tokio::sync::mpsc::Receiver<T>;
#[cfg(feature = "platform-tokio")]
pub use std::time::Instant;
#[cfg(feature = "platform-tokio")]
pub use tokio::sync::Notify;
#[cfg(feature = "platform-tokio")]
pub use tokio::task::JoinHandle;
#[cfg(feature = "platform-tokio")]
pub use tokio::time::error::Elapsed;
#[cfg(feature = "platform-tokio")]
pub use tokio_util::sync::CancellationToken;

/// Sleeps for the given duration.
#[cfg(feature = "platform-tokio")]
pub async fn sleep(dur: Duration) {
    #[cfg(feature = "platform-embassy")]
    if let Some(sleep) = embassy_impl::sleep_fn() {
        return sleep(dur).await;
    }
    tokio::time::sleep(dur).await;
}

/// Applies a timeout to a future.
#[cfg(feature = "platform-tokio")]
pub async fn timeout<T>(dur: Duration, future: impl Future<Output = T>) -> Result<T, Elapsed> {
    tokio::time::timeout(dur, future).await
}

/// Spawns a task on the platform runtime.
#[cfg(feature = "platform-tokio")]
pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(future)
}

/// Spawns a task that resolves through the returned `JoinHandle`.
#[cfg(feature = "platform-tokio")]
pub fn spawn_with_result<F, T>(future: F) -> JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    tokio::spawn(future)
}

/// Whether the stack runs on the embassy runtime: always on embassy-only
/// builds, and after [`set_spawn_fn`] when tokio is compiled in too.
pub(crate) fn embassy_runtime() -> bool {
    #[cfg(all(feature = "platform-tokio", feature = "platform-embassy"))]
    {
        embassy_impl::spawn_fn().is_some()
    }
    #[cfg(not(all(feature = "platform-tokio", feature = "platform-embassy")))]
    {
        cfg!(not(feature = "platform-tokio"))
    }
}

/// Spawns a task, dropping its output, on the runtime the stack runs on.
pub(crate) fn spawn_detached<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    #[cfg(all(feature = "platform-tokio", feature = "platform-embassy"))]
    if let Some(spawn) = embassy_impl::spawn_fn() {
        spawn(alloc::boxed::Box::new(future));
        return;
    }
    #[cfg(feature = "platform-tokio")]
    tokio::spawn(future);
    #[cfg(not(feature = "platform-tokio"))]
    spawn(future);
}

/// Output of `future`, or `None` when `dur` elapses first, on the runtime the
/// stack runs on.
pub(crate) async fn timeout_opt<T>(dur: Duration, future: impl Future<Output = T>) -> Option<T> {
    match select2(core::pin::pin!(future), core::pin::pin!(sleep(dur))).await {
        Either::A(out) => Some(out),
        Either::B(()) => None,
    }
}

// ── embassy backend ──
//
// sleep/Instant → embassy-time；Notify → embassy-sync Signal；
// mpsc → this crate's unbounded channel (critical-section + Signal);
// spawn → injected function pointer (the application calls
// [`set_spawn_fn`] after executor init).
// CancellationToken keeps using tokio-util's `sync` feature — it does not
// depend on the tokio runtime.
#[cfg(feature = "platform-embassy")]
pub mod embassy_impl {
    use alloc::boxed::Box;
    #[cfg(not(feature = "platform-tokio"))]
    use alloc::sync::Arc;
    use core::future::Future;
    use core::sync::atomic::{AtomicPtr, Ordering};

    #[cfg(not(feature = "platform-tokio"))]
    use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
    #[cfg(not(feature = "platform-tokio"))]
    use embassy_sync::signal::Signal;
    // Only the embassy-only build uses embassy-sync.
    #[cfg(feature = "platform-tokio")]
    use embassy_sync as _;

    /// Spawn function injected by the application: hands a boxed future to the
    /// executor's task pool.
    pub type SpawnFn = fn(Box<dyn Future<Output = ()> + Send>);

    static SPAWN_FN: AtomicPtr<SpawnFn> = AtomicPtr::new(core::ptr::null_mut());

    /// Called once by the application after executor init (thread-safe).
    /// When tokio is compiled in too, this moves the stack onto the embassy
    /// runtime for the rest of the process.
    pub fn set_spawn_fn(f: SpawnFn) {
        // `SPAWN_FN` selects the runtime, so `sleep` must be ready first.
        #[cfg(feature = "platform-tokio")]
        let _ = SLEEP_FN.set(sleep);
        let leaked = alloc::boxed::Box::leak(alloc::boxed::Box::new(f));
        SPAWN_FN.store(leaked as *mut SpawnFn, Ordering::Release);
    }

    #[cfg(feature = "platform-tokio")]
    type SleepFn = fn(core::time::Duration) -> core::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

    // Embassy-time is reached only through this pointer, which only
    // `set_spawn_fn` stores, so a binary that never selects embassy needs no
    // time driver.  This relies on the linker discarding unreferenced
    // sections: with `-C link-dead-code`, such a binary fails to link on
    // `_embassy_time_now` and `_embassy_time_schedule_wake`.
    #[cfg(feature = "platform-tokio")]
    static SLEEP_FN: std::sync::OnceLock<SleepFn> = std::sync::OnceLock::new();

    #[cfg(feature = "platform-tokio")]
    fn sleep(dur: core::time::Duration) -> core::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(embassy_time::Timer::after(
            embassy_time::Duration::from_micros(dur.as_micros().min(u64::MAX as u128) as u64),
        ))
    }

    #[cfg(feature = "platform-tokio")]
    pub(crate) fn sleep_fn() -> Option<SleepFn> {
        SLEEP_FN.get().copied()
    }

    #[cfg(feature = "platform-tokio")]
    pub(crate) fn spawn_fn() -> Option<SpawnFn> {
        let ptr = SPAWN_FN.load(Ordering::Acquire);
        // SAFETY: `ptr` was set from a leaked `SpawnFn` and never cleared.
        (!ptr.is_null()).then(|| unsafe { *ptr })
    }

    /// Internal shared Notify channel (Signal's `()` semantics match tokio
    /// Notify's waiter wakeup).
    #[cfg(not(feature = "platform-tokio"))]
    #[derive(Clone)]
    pub struct Notify {
        signal: Arc<Signal<CriticalSectionRawMutex, ()>>,
    }

    #[cfg(not(feature = "platform-tokio"))]
    impl Notify {
        pub fn new() -> Self {
            Self {
                signal: Arc::new(Signal::new()),
            }
        }

        /// Cancel-safe (`Signal::wait` guarantees no lost values).
        pub fn notified(&self) -> impl Future<Output = ()> + '_ {
            self.signal.wait()
        }

        pub fn notify_waiters(&self) {
            self.signal.signal(());
        }

        pub fn notify_one(&self) {
            self.signal.signal(());
        }
    }

    #[cfg(not(feature = "platform-tokio"))]
    impl Default for Notify {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Waits inside the executor context until the spawn function is injected
    /// (briefly enters a critical section internally).
    #[cfg(not(feature = "platform-tokio"))]
    pub(crate) fn with_spawn_fn<R>(f: impl FnOnce(SpawnFn) -> R) -> R {
        critical_section::with(|_| {
            let ptr = SPAWN_FN.load(Ordering::Acquire);
            assert!(!ptr.is_null(), "platform: spawn fn not configured");
            f(unsafe { *ptr })
        })
    }
}

#[cfg(feature = "platform-embassy")]
pub use embassy_impl::set_spawn_fn;
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub use embassy_impl::Notify as EmbassyNotify;
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub use mpsc::bounded::{Receiver as BoundedReceiver, Sender as BoundedSender};
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub use EmbassyNotify as Notify;

/// Instant wrapper: unifies the `+ core::time::Duration` and
/// `checked_duration_since` call shapes (std backend =
/// `std::time::Instant`; embassy = `embassy_time::Instant`).
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(embassy_time::Instant);

#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
impl Instant {
    pub fn now() -> Self {
        Self(embassy_time::Instant::now())
    }

    pub fn checked_duration_since(&self, earlier: Self) -> Option<core::time::Duration> {
        if self.0 >= earlier.0 {
            let d = self.0 - earlier.0;
            let micros = d.as_micros();
            Some(core::time::Duration::from_micros(micros))
        } else {
            None
        }
    }
}

#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
impl core::ops::Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, rhs: Duration) -> Instant {
        Self(
            self.0
                + embassy_time::Duration::from_micros(rhs.as_micros().min(u64::MAX as u128) as u64),
        )
    }
}

#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub async fn sleep(dur: Duration) {
    embassy_time::Timer::after(embassy_time::Duration::from_micros(
        dur.as_micros().min(u64::MAX as u128) as u64,
    ))
    .await;
}

/// Applies a timeout to a future. `Err` = timed out (callers only
/// distinguish success from timeout).
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub async fn timeout<T>(
    dur: Duration,
    future: impl Future<Output = T>,
) -> Result<T, embassy_time::TimeoutError> {
    embassy_time::with_timeout(
        embassy_time::Duration::from_micros(dur.as_micros().min(u64::MAX as u128) as u64),
        future,
    )
    .await
}

/// Spawns a task through the injected spawn function (see [`set_spawn_fn`]).
///
/// The embassy backend cannot provide a `JoinHandle` for an arbitrary
/// future — call sites that need the result use [`spawn_with_result`]
/// (a capacity-1 result channel + a Future-shaped handle).
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub fn spawn<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let boxed: alloc::boxed::Box<dyn Future<Output = ()> + Send> = alloc::boxed::Box::new(future);
    embassy_impl::with_spawn_fn(|spawn| spawn(boxed));
}

/// embassy backend JoinHandle: receiving end of a capacity-1 result
/// channel (impl Future).
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub struct JoinHandle<T> {
    rx: crate::platform::mpsc::BoundedReceiver<T>,
}

#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
impl<T: Send + 'static> Future for JoinHandle<T> {
    type Output = T;
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<T> {
        let this = self.get_mut();
        let fut = this.rx.recv();
        let mut fut = core::pin::pin!(fut);
        core::future::Future::poll(fut.as_mut(), cx) // Receiver::recv is cancel-safe; recv yields Option<T> and the spawn side always sends a value
            .map(|opt| opt.expect("spawn_with_result sender alive"))
    }
}

/// Spawns a task that resolves through the returned `JoinHandle`.
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub fn spawn_with_result<F, T>(future: F) -> JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = crate::platform::mpsc::channel::<T>(1);
    spawn(async move {
        let out = future.await;
        let _ = tx.try_send(out);
    });
    JoinHandle { rx }
}

#[cfg(all(not(feature = "platform-tokio"), not(feature = "platform-embassy")))]
compile_error!(
    "rsipstack: no platform backend enabled; enable \"platform-tokio\" (host) \
     or \"platform-embassy\" (embedded, WP3)"
);

// ── internal data-structure primitives (implemented per backend in sync.rs) ──
pub mod sync;

// ── CancellationToken for the embassy backend (tokio-util `sync` does
// not depend on the tokio runtime) ──
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub mod token;
#[cfg(all(feature = "platform-embassy", not(feature = "platform-tokio")))]
pub use token::CancellationToken;
