use rustix::time::{ClockId, clock_gettime};
pub fn boottime() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    // Floor the oldest observation. Keep a separate margin for timer units
    // and sub-millisecond skew in the kernel adapter.
    (t.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add(t.tv_nsec as u64 / 1_000_000)
}

/// Pair BOOTTIME with MONOTONIC, which stops during suspend.
pub fn sample() -> (u64, u64) {
    let boot = boottime();
    let t = clock_gettime(ClockId::Monotonic);
    (
        boot,
        (t.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add(t.tv_nsec as u64 / 1_000_000),
    )
}
