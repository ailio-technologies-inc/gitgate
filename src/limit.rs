//! Per-caller rate limits: a token bucket per caller name, so one runaway agent cannot spend the shared credential's
//! GitHub rate limit for everyone.

use std::{collections::HashMap, sync::Mutex, time::Instant};

#[derive(Default)]
pub struct Limiter {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl Limiter {
    /// Takes one request from `caller`'s bucket (`per_minute` refill, `burst` capacity). `Err(seconds)` says when the
    /// next one will be allowed. A `per_minute` of 0 is no limit.
    pub fn take(&self, caller: &str, per_minute: u32, burst: u32) -> Result<(), u64> {
        self.take_at(caller, per_minute, burst, Instant::now())
    }

    fn take_at(&self, caller: &str, per_minute: u32, burst: u32, now: Instant) -> Result<(), u64> {
        if per_minute == 0 {
            return Ok(());
        }
        let cap = f64::from(if burst == 0 { per_minute } else { burst });
        let rate = f64::from(per_minute) / 60.0;
        let mut b = self.buckets.lock().unwrap();
        let (tokens, at) = b.entry(caller.to_string()).or_insert((cap, now));
        *tokens = (*tokens + now.saturating_duration_since(*at).as_secs_f64() * rate).min(cap);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - *tokens) / rate).ceil().max(1.0) as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn buckets() {
        let l = Limiter::default();
        let t = Instant::now();
        for _ in 0..3 {
            assert!(l.take_at("a", 60, 3, t).is_ok());
        }
        assert_eq!(l.take_at("a", 60, 3, t), Err(1));
        assert!(l.take_at("b", 60, 3, t).is_ok(), "per caller");
        assert!(
            l.take_at("a", 60, 3, t + Duration::from_millis(1000))
                .is_ok(),
            "refilled one per second"
        );
        assert!(
            l.take_at("a", 60, 3, t + Duration::from_millis(1000))
                .is_err()
        );
        assert!(l.take_at("a", 0, 0, t).is_ok(), "0 is no limit");
        assert_eq!(l.take_at("c", 6, 1, t), Ok(()));
        assert_eq!(l.take_at("c", 6, 1, t), Err(10));
    }
}
