use core::{fmt, net::IpAddr, time::Duration};
use std::{
    collections::{BTreeSet, HashMap, hash_map::Entry},
    sync::{Mutex, PoisonError},
    thread,
    time::Instant,
};

use tracing::{debug, info};

/// Per-source penalties for clients that misbehave before authenticating
#[derive(Debug, Default)]
pub(crate) struct Penalties {
    sources: Mutex<Sources>,
}

impl Penalties {
    /// Start tracking a connection from `addr` that has yet to authenticate
    ///
    /// Unless [`PendingPenalty::cancel()`] is called, `addr` is penalized when the returned value
    /// is dropped.
    pub(crate) fn pending(&self, addr: IpAddr) -> PendingPenalty<'_> {
        PendingPenalty {
            penalties: self,
            addr,
            reason: Some(Penalty::NoAuth),
        }
    }

    /// Penalize `addr` for a connection that failed in the given way
    pub(crate) fn penalize(&self, addr: IpAddr, penalty: Penalty, now: Instant) {
        let addr = addr.to_canonical();
        self.sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .for_addr(addr)
            .penalize(addr, penalty, now);
    }

    /// Check whether connections from `addr` are allowed
    ///
    /// Returns the reason for the most recent penalty if `addr` has an active penalty.
    pub(crate) fn check(&self, addr: IpAddr, now: Instant) -> Result<(), Penalty> {
        let addr = addr.to_canonical();
        let mut sources = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        let table = sources.for_addr(addr);
        table.expire(now);
        match table.by_addr.get(&addr) {
            Some(entry) if entry.active => Err(entry.reason),
            _ => Ok(()),
        }
    }
}

/// Penalized source addresses, per address family
#[derive(Debug, Default)]
struct Sources {
    v4: Table,
    v6: Table,
}

impl Sources {
    fn for_addr(&mut self, addr: IpAddr) -> &mut Table {
        match addr {
            IpAddr::V4(_) => &mut self.v4,
            IpAddr::V6(_) => &mut self.v6,
        }
    }
}

/// Penalties for addresses of a single address family
#[derive(Debug, Default)]
struct Table {
    by_addr: HashMap<IpAddr, TableEntry>,
    /// The same entries as `by_addr`, ordered by expiry
    by_expiry: BTreeSet<(Instant, IpAddr)>,
}

impl Table {
    fn penalize(&mut self, addr: IpAddr, penalty: Penalty, now: Instant) {
        self.expire(now);
        let duration = penalty.duration();
        let entry = match self.by_addr.entry(addr) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let expiry = now + duration;
                let active = duration > MIN_ACTIVE;
                entry.insert(TableEntry {
                    expiry,
                    active,
                    reason: penalty,
                });
                self.by_expiry.insert((expiry, addr));

                if active {
                    info!(%addr, ?duration, reason = %penalty, "new active penalty");
                } else {
                    debug!(%addr, ?duration, reason = %penalty, "new deferred penalty");
                }

                // Only one entry was added, so dropping the one that would expire first makes room
                if self.by_addr.len() > MAX_SOURCES {
                    // An entry was just inserted into `by_expiry`, so it can't be empty
                    let (_, addr) = self.by_expiry.pop_first().expect("no penalties to drop");
                    debug!(%addr, "penalty table full, dropping penalty");
                    self.by_addr.remove(&addr);
                }
                return;
            }
        };

        // Penalties from concurrent connections accumulate, up to the maximum
        self.by_expiry.remove(&(entry.expiry, addr));
        entry.expiry = (entry.expiry + duration).min(now + MAX_DURATION);
        entry.reason = penalty;
        self.by_expiry.insert((entry.expiry, addr));

        let remaining = entry.expiry - now;
        if !entry.active && remaining > MIN_ACTIVE {
            entry.active = true;
            info!(%addr, ?remaining, reason = %penalty, "activating penalty");
        } else {
            debug!(%addr, ?remaining, reason = %penalty, "extended penalty");
        }
    }

    /// Remove all penalties that expired before `now`
    fn expire(&mut self, now: Instant) {
        while let Some(&(expiry, addr)) = self.by_expiry.first() {
            if expiry >= now {
                break;
            }

            self.by_expiry.pop_first();
            self.by_addr.remove(&addr);
        }
    }
}

#[derive(Debug)]
struct TableEntry {
    expiry: Instant,
    /// Whether connections from this address are currently refused
    ///
    /// A penalty becomes active once more than [`MIN_ACTIVE`] of penalty time is outstanding.
    active: bool,
    /// The most recent reason for this address to be penalized
    reason: Penalty,
}

/// A penalty for a connection that has not yet authenticated
///
/// When dropped, the source address of the connection is penalized for the current `reason`.
/// If the connection is dropped while panicking, it is penalized with [`Penalty::Crash`].
pub(crate) struct PendingPenalty<'a> {
    penalties: &'a Penalties,
    addr: IpAddr,
    /// The reason to penalize the connection for if it is dropped now
    reason: Option<Penalty>,
}

impl PendingPenalty<'_> {
    /// Cancel the penalty, because the connection authenticated successfully
    pub(crate) fn cancel(mut self) {
        self.reason = None;
    }

    /// Penalize the connection for exceeding the time allowed for authentication
    ///
    /// Like OpenSSH, keeps a penalty for the client's behavior until then if that is larger, so
    /// that clients cannot evade it by letting the timeout expire.
    pub(crate) fn timed_out(&mut self) {
        self.reason = Some(match self.reason {
            Some(reason) if reason.duration() > Penalty::GraceExceeded.duration() => reason,
            _ => Penalty::GraceExceeded,
        });
    }

    /// Record that the client attempted to authenticate
    pub(crate) fn attempted(&mut self) {
        if let Some(Penalty::NoAuth) = self.reason {
            self.reason = Some(Penalty::AuthFail);
        }
    }

    /// Record that the client attempted to authenticate as an invalid user
    ///
    /// This takes precedence over failed authentication attempts for valid users.
    pub(crate) fn invalid_user(&mut self) {
        if self.reason != Some(Penalty::Crash) {
            self.reason = Some(Penalty::InvalidUser);
        }
    }

    /// Record that handling the connection caused a crash that did not unwind through it
    ///
    /// For example, a panic in a blocking task that was caught by joining it.
    pub(crate) fn crashed(&mut self) {
        self.reason = Some(Penalty::Crash);
    }
}

#[cfg(test)]
impl PendingPenalty<'_> {
    /// The reason the connection would be penalized for if it were dropped now
    pub(crate) fn reason(&self) -> Option<Penalty> {
        self.reason
    }
}

impl Drop for PendingPenalty<'_> {
    fn drop(&mut self) {
        let penalty = match (thread::panicking(), self.reason) {
            (true, _) => Penalty::Crash,
            (false, Some(reason)) => reason,
            (false, None) => return,
        };

        self.penalties.penalize(self.addr, penalty, Instant::now());
    }
}

/// Reasons for penalizing a source address
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Penalty {
    /// The client disconnected after one or more failed authentication attempts
    AuthFail,
    /// Handling the connection caused a crash
    Crash,
    /// The client did not complete authentication in time
    GraceExceeded,
    /// The client attempted to authenticate as an invalid user
    InvalidUser,
    /// The client disconnected without attempting authentication
    NoAuth,
}

impl Penalty {
    /// The penalty time added for each connection that failed in this way
    ///
    /// These match the defaults for OpenSSH's `PerSourcePenalties`.
    fn duration(self) -> Duration {
        Duration::from_secs(match self {
            Self::AuthFail => 5,
            Self::Crash => 90,
            Self::GraceExceeded => 10,
            Self::InvalidUser => 5,
            Self::NoAuth => 1,
        })
    }
}

impl fmt::Display for Penalty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthFail => "failed authentication",
            Self::Crash => "caused crash",
            Self::GraceExceeded => "exceeded login grace time",
            Self::InvalidUser => "attempted authentication by invalid user",
            Self::NoAuth => "connections without attempting authentication",
        })
    }
}

/// Outstanding penalty time required before connections from an address are refused
const MIN_ACTIVE: Duration = Duration::from_secs(15);
/// Maximum outstanding penalty time for a single address
const MAX_DURATION: Duration = Duration::from_secs(600);
/// Maximum number of penalized addresses per address family
const MAX_SOURCES: usize = 65_536;

#[cfg(test)]
mod tests {
    use core::{
        net::{Ipv4Addr, Ipv6Addr},
        panic::AssertUnwindSafe,
    };
    use std::{panic::catch_unwind, sync::Arc};

    use tokio::task::yield_now;

    use super::*;

    #[test]
    fn deferred_until_threshold() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let now = Instant::now();

        // 3 failed attempts add 15s, which is not more than the activation threshold
        for _ in 0..3 {
            penalties.penalize(addr, Penalty::AuthFail, now);
            assert_eq!(penalties.check(addr, now), Ok(()));
        }

        penalties.penalize(addr, Penalty::AuthFail, now);
        assert_eq!(penalties.check(addr, now), Err(Penalty::AuthFail));

        // Other addresses are not affected
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(penalties.check(other, now), Ok(()));
    }

    #[test]
    fn no_auth() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let now = Instant::now();

        // Occasional connections without authentication attempts are not refused
        for _ in 0..15 {
            penalties.penalize(addr, Penalty::NoAuth, now);
            assert_eq!(penalties.check(addr, now), Ok(()));
        }

        penalties.penalize(addr, Penalty::NoAuth, now);
        assert_eq!(penalties.check(addr, now), Err(Penalty::NoAuth));
    }

    #[test]
    fn reasons() {
        // These match the reasons that OpenSSH logs for its penalties
        for (penalty, reason) in [
            (Penalty::AuthFail, "failed authentication"),
            (Penalty::Crash, "caused crash"),
            (Penalty::GraceExceeded, "exceeded login grace time"),
            (
                Penalty::InvalidUser,
                "attempted authentication by invalid user",
            ),
            (
                Penalty::NoAuth,
                "connections without attempting authentication",
            ),
        ] {
            assert_eq!(penalty.to_string(), reason);
        }
    }

    #[test]
    fn immediately_active() {
        let penalties = Penalties::default();
        let addr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let now = Instant::now();

        penalties.penalize(addr, Penalty::Crash, now);
        assert_eq!(penalties.check(addr, now), Err(Penalty::Crash));
        assert_eq!(
            penalties.check(addr, now + Duration::from_secs(90)),
            Err(Penalty::Crash)
        );
        assert_eq!(penalties.check(addr, now + Duration::from_secs(91)), Ok(()));
    }

    #[test]
    fn expiry() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let now = Instant::now();

        penalties.penalize(addr, Penalty::GraceExceeded, now);
        // After the first penalty expired, the next one starts from zero again
        let later = now + Duration::from_secs(11);
        penalties.penalize(addr, Penalty::GraceExceeded, later);
        assert_eq!(penalties.check(addr, later), Ok(()));

        penalties.penalize(addr, Penalty::GraceExceeded, later);
        assert_eq!(penalties.check(addr, later), Err(Penalty::GraceExceeded));
        assert_eq!(
            penalties.check(addr, later + Duration::from_secs(21)),
            Ok(())
        );
    }

    #[test]
    fn capped() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let now = Instant::now();

        for _ in 0..20 {
            penalties.penalize(addr, Penalty::Crash, now);
        }

        let max = now + MAX_DURATION;
        assert_eq!(penalties.check(addr, max), Err(Penalty::Crash));
        assert_eq!(penalties.check(addr, max + Duration::from_secs(1)), Ok(()));
    }

    #[test]
    fn ipv4_mapped() {
        let penalties = Penalties::default();
        let v4 = Ipv4Addr::new(192, 0, 2, 1);
        let now = Instant::now();

        penalties.penalize(IpAddr::V6(v4.to_ipv6_mapped()), Penalty::Crash, now);
        assert_eq!(penalties.check(IpAddr::V4(v4), now), Err(Penalty::Crash));
    }

    #[test]
    fn overflow_drops_soonest_expiry() {
        let mut table = Table::default();
        let now = Instant::now();

        for i in 0..MAX_SOURCES as u32 {
            let addr = IpAddr::V4(Ipv4Addr::from(i));
            table.penalize(addr, Penalty::Crash, now + Duration::from_millis(i.into()));
        }

        let addr = IpAddr::V4(Ipv4Addr::from(u32::MAX));
        table.penalize(addr, Penalty::Crash, now + Duration::from_secs(60));
        assert_eq!(table.by_addr.len(), MAX_SOURCES);
        assert_eq!(table.by_expiry.len(), MAX_SOURCES);
        assert!(!table.by_addr.contains_key(&IpAddr::V4(Ipv4Addr::from(0))));
        assert!(table.by_addr.contains_key(&IpAddr::V4(Ipv4Addr::from(1))));
        assert!(table.by_addr.contains_key(&addr));
    }

    #[test]
    fn pending_penalty() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        penalties.pending(addr).cancel();
        assert!(penalties.sources.lock().unwrap().v4.by_addr.is_empty());

        let mut penalty = penalties.pending(addr);
        penalty.attempted();
        penalty.invalid_user();
        penalty.attempted();
        assert_eq!(penalty.reason, Some(Penalty::InvalidUser));
        penalty.timed_out();
        assert_eq!(penalty.reason, Some(Penalty::GraceExceeded));
        drop(penalty);

        let sources = penalties.sources.lock().unwrap();
        assert_eq!(sources.v4.by_addr[&addr].reason, Penalty::GraceExceeded);
    }

    /// Penalties must not reveal whether a user exists
    #[test]
    fn invalid_user_indistinguishable() {
        assert_eq!(
            Penalty::InvalidUser.duration(),
            Penalty::AuthFail.duration()
        );
    }

    #[test]
    fn crashed() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        let mut penalty = penalties.pending(addr);
        penalty.attempted();
        penalty.crashed();
        penalty.invalid_user();
        penalty.timed_out();
        assert_eq!(penalty.reason, Some(Penalty::Crash));
    }

    /// Panics in tasks drop the task's future while unwinding, so they are penalized as crashes
    #[tokio::test]
    async fn crash_in_task() {
        let penalties = Arc::new(Penalties::default());
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        let task = tokio::spawn({
            let penalties = penalties.clone();
            async move {
                let _penalty = penalties.pending(addr);
                yield_now().await;
                panic!("crash during authentication");
            }
        });

        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(penalties.check(addr, Instant::now()), Err(Penalty::Crash));
    }

    #[test]
    fn crash() {
        let penalties = Penalties::default();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

        let result = catch_unwind(AssertUnwindSafe(|| {
            let _penalty = penalties.pending(addr);
            panic!("crash during authentication");
        }));
        assert!(result.is_err());
        assert_eq!(penalties.check(addr, Instant::now()), Err(Penalty::Crash));
    }
}
