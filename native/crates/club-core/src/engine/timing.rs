//! Opt-in, monotonic measurements. Never log profile, endpoint or PAC data.
use std::time::Instant;

pub(super) struct Timing(Option<(Instant, Instant)>);

impl Timing {
    pub(super) fn start() -> Self {
        let now = Instant::now();
        Self(std::env::var_os("CLASH_CLUB_NETWORK_TIMING").map(|_| (now, now)))
    }

    pub(super) fn mark(&mut self, stage: &'static str) {
        if let Some((start, last)) = &mut self.0 {
            let now = Instant::now();
            eprintln!(
                "network stage={stage} elapsed_us={} total_us={}",
                (now - *last).as_micros(),
                (now - *start).as_micros()
            );
            *last = now;
        }
    }
}
