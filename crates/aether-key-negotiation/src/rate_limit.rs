use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};

use crate::SOURCE_RATE_WINDOW;

/// The bucket a source address is counted in.
///
/// IPv4 is counted per address. IPv6 is counted per **`/64`**, because that is
/// the smallest block an ordinary subscriber is handed: counting per exact
/// address would let one host walk through 2^64 of them and never reach the
/// limit, which makes the whole per-source budget decorative on IPv6.
///
/// The trade-off is deliberate and stated: several legitimate clients behind
/// one `/64` share one budget, exactly as several clients behind one IPv4 NAT
/// already do.
///
/// The source is canonicalized first. A dual-stack `[::]` socket reports an
/// IPv4 client as `::ffff:a.b.c.d`, whose first 64 bits are all zero: taken
/// as IPv6, every IPv4 client on the Internet would land in the single bucket
/// `::/64` and one of them could exhaust it for all the others.
pub(crate) fn rate_bucket(source: IpAddr) -> IpAddr {
    match source.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
    }
}

/// Counts recent events per key, over a sliding window.
///
/// Deliberately a plain map behind a mutex rather than a background sweeper:
/// entries are pruned on insertion, so a key that stops appearing costs
/// nothing, and the map never outgrows the number of keys seen within one
/// window.
pub(crate) struct RateLimiter<K> {
    pub(crate) seen: HashMap<K, (Instant, u32)>,
    budget: u32,
}

impl<K: Hash + Eq> RateLimiter<K> {
    pub(crate) fn new(budget: u32) -> Self {
        Self {
            seen: HashMap::new(),
            budget,
        }
    }

    /// `true` if this key may consume one more unit of budget.
    pub(crate) fn admit(&mut self, key: K, now: Instant) -> bool {
        self.seen
            .retain(|_, (started, _)| now.duration_since(*started) < SOURCE_RATE_WINDOW);
        let entry = self.seen.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= SOURCE_RATE_WINDOW {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.budget
    }
}

/// Counts the connections each source holds right now.
///
/// Where [`RateLimiter`] bounds how fast a source opens connections, this
/// bounds how many it keeps. An entry lives only as long as its source holds a
/// connection, so the map never outgrows the global connection ceiling.
pub(crate) struct SourceSlots {
    active: Mutex<HashMap<IpAddr, usize>>,
    limit: usize,
}

impl SourceSlots {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(HashMap::new()),
            limit,
        })
    }

    /// A slot for `source`, or `None` if it already holds its full share.
    /// The slot is given back when the returned guard is dropped, whatever
    /// ends the connection.
    pub(crate) fn try_acquire(self: &Arc<Self>, source: IpAddr) -> Option<SourceSlot> {
        // A poisoned lock must not open the port wide: refuse instead.
        let mut active = self.active.lock().ok()?;
        let held = active.get(&source).copied().unwrap_or(0);
        if held >= self.limit {
            return None;
        }
        active.insert(source, held.saturating_add(1));
        Some(SourceSlot {
            slots: Arc::clone(self),
            source,
        })
    }

    #[cfg(test)]
    pub(crate) fn sources(&self) -> usize {
        self.active.lock().unwrap().len()
    }
}

/// One connection's share of its source's budget, given back on drop.
pub(crate) struct SourceSlot {
    slots: Arc<SourceSlots>,
    source: IpAddr,
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut active = self
            .slots
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match active.get_mut(&self.source) {
            Some(held) if *held > 1 => *held = held.saturating_sub(1),
            _ => {
                active.remove(&self.source);
            }
        }
    }
}
