//! UTC and elapsed time are sampled together by Core under one lock.
//! The audit floor is also checked in SQLite at every trusted operation.
use super::{Clock, Error, Sample};
use std::{sync::Mutex, time::Instant};

pub(crate) struct InstanceClock {
    origin: Instant,
    last: Mutex<Option<Sample>>,
    // One serial domain per daemon. Advance the generation before every
    // potentially visibility-changing writer turn, even one that rolls back.
    order: Mutex<Order>,
    #[cfg(test)]
    pub(crate) probe: Probe,
}
#[derive(Default)]
struct Order {
    generation: u64,
    sequence: u64,
    #[cfg(test)]
    trace: Vec<(u64, char)>,
}
impl InstanceClock {
    pub(crate) fn invalidate(&self) -> Result<(), Error> {
        let mut order = self.order.lock().map_err(|_| Error::NotReady)?;
        order.generation = order.generation.checked_add(1).ok_or(Error::NotReady)?;
        Ok(())
    }
    pub(crate) fn generation(&self) -> Result<u64, Error> {
        Ok(self.order.lock().map_err(|_| Error::NotReady)?.generation)
    }
    // Only the terminal HTTP/CLI poll may move its already built output here.
    // No blocking socket, stdout, database, queue or application callback.
    pub(crate) fn accept_output<T>(
        &self,
        generation: u64,
        mut horizon: super::Horizon,
        deadline: Instant,
        value: T,
    ) -> Result<(u64, T), Error> {
        let mut order = self.order.try_lock().map_err(|_| Error::WriterBusy)?;
        if generation != order.generation {
            return Err(Error::NotFound);
        }
        let mut last = self.last.try_lock().map_err(|_| Error::WriterBusy)?;
        let now = Self::accept(&mut last, self.now()?)?;
        horizon.check(now).map_err(|_| Error::NotFound)?;
        if Instant::now() >= deadline {
            return Err(Error::RequestTimeout);
        }
        order.sequence = order.sequence.checked_add(1).ok_or(Error::NotReady)?;
        #[cfg(test)]
        {
            let n = order.sequence;
            order.trace.push((n, 'H'));
        }
        Ok((order.sequence, value))
    }
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: Mutex::new(None),
            order: Mutex::default(),
            #[cfg(test)]
            probe: Probe::default(),
        }
    }
    fn now(&self) -> Result<Sample, Error> {
        let current = Sample {
            utc_ms: crate::config::now_unix_ms(),
            elapsed_ms: u64::try_from(self.origin.elapsed().as_millis())
                .map_err(|_| Error::NotReady)?,
        };
        Ok(current)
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
        let current = self.now()?;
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

#[cfg(test)]
impl InstanceClock {
    pub(crate) fn point(&self, label: char) {
        let mut o = self.order.lock().unwrap();
        o.sequence += 1;
        let n = o.sequence;
        o.trace.push((n, label));
    }
    pub(crate) fn occupy_sink(
        &self,
        ready: tokio::sync::oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        let _guard = self.order.lock().unwrap();
        ready.send(()).unwrap();
        release
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
    }
    pub(crate) fn trace(&self) -> Vec<(u64, char)> {
        self.order.lock().unwrap().trace.clone()
    }
}
#[cfg(test)]
pub(crate) use instrumentation::{Edge, Probe};
#[cfg(test)]
mod instrumentation {
    use std::sync::Mutex;
    use tokio::sync::oneshot;
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Edge {
        BeforeQueue,
        BeforeOutput,
        AfterOutput,
    }
    struct Wait {
        at: Edge,
        reached: oneshot::Sender<u64>,
        resume: oneshot::Receiver<()>,
    }
    #[derive(Default)]
    pub(crate) struct Probe(Mutex<Option<Wait>>);
    impl Probe {
        pub(crate) fn arm(&self, at: Edge) -> (oneshot::Receiver<u64>, oneshot::Sender<()>) {
            let (reached, r) = oneshot::channel();
            let (c, resume) = oneshot::channel();
            let mut state = self.0.lock().unwrap();
            assert!(state.is_none());
            *state = Some(Wait {
                at,
                reached,
                resume,
            });
            (r, c)
        }
        pub(crate) async fn hit(&self, at: Edge, sequence: u64) {
            let wait = {
                let mut state = self.0.lock().unwrap();
                if state.as_ref().is_some_and(|w| w.at == at) {
                    state.take()
                } else {
                    None
                }
            };
            if let Some(w) = wait {
                let _ = w.reached.send(sequence);
                let _ = w.resume.await;
            }
        }
    }
}
