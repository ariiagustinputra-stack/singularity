//! UTC and elapsed time are sampled together by Core under one lock.
//! The audit floor is also checked in SQLite at every trusted operation.
use super::{Clock, Error, Sample};
use std::{sync::Mutex, time::Instant};

pub(crate) struct InstanceClock {
    origin: Instant,
    last: Mutex<Option<Sample>>,
}
impl InstanceClock {
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: Mutex::new(None),
        }
    }
    fn accept(last: &mut Option<Sample>, current: Sample) -> Result<Sample, Error> {
        if current.utc_ms <= 0
            || last.is_some_and(|prev| {
                current.utc_ms < prev.utc_ms || current.elapsed_ms < prev.elapsed_ms
            })
        {
            return Err(Error::NotReady);
        }
        *last = Some(current);
        Ok(current)
    }
}
impl Clock for InstanceClock {
    fn sample(&self) -> Result<Sample, Error> {
        let mut last = self.last.lock().map_err(|_| Error::NotReady)?;
        let current = Sample {
            utc_ms: crate::config::now_unix_ms(),
            elapsed_ms: u64::try_from(self.origin.elapsed().as_millis())
                .map_err(|_| Error::NotReady)?,
        };
        Self::accept(&mut last, current)
    }
}
#[test]
fn refused_observation_cannot_reduce_either_floor() {
    let mut last = None;
    let mut observe =
        |utc_ms, elapsed_ms| InstanceClock::accept(&mut last, Sample { utc_ms, elapsed_ms });
    assert!(observe(0, 0).is_err());
    assert!(observe(300, 90).is_ok());
    assert!(observe(299, 91).is_err());
    assert!(observe(298, 92).is_err());
    assert!(observe(301, 89).is_err());
    assert!(observe(300, 90).is_ok());
    assert!(observe(301, 91).is_ok());
}
