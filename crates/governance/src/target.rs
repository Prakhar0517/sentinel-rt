//! Targets, parsed once into a single canonical form.
//!
//! Allowlist bypasses usually come from two tools reading one string
//! differently (`0177.0.0.1`, `2130706433`, `::ffff:10.0.0.1`). So anything
//! ambiguous is rejected here, and everything else is normalised before it is
//! compared, signed or handed to an adapter.

use std::{fmt, net::IpAddr, str::FromStr};

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Widest networks an authorization may name. `0.0.0.0/0` is not an allowlist.
const MIN_PREFIX_V4: u8 = 16;
const MIN_PREFIX_V6: u8 = 48;

/// A host name, an IP address or a network.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target(Kind);

// Private, so a `Target` that skipped validation can't be built.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    Net(IpNet),
    Ip(IpAddr),
    Host(String),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("{0:?} is not a plain host name, IP address or CIDR (no URLs, ports or wildcards)")]
    Malformed(String),
    #[error("{0} is not a single, specific destination")]
    NotUnicast(String),
    #[error("{0} has host bits set; write the network address or a single IP")]
    HostBitsSet(IpNet),
    #[error(
        "{0} is too wide; the widest networks allowed are /{MIN_PREFIX_V4} and /{MIN_PREFIX_V6}"
    )]
    TooWide(IpNet),
}

impl Target {
    /// Whether an allowlist entry `self` includes `requested`.
    ///
    /// A network must contain the whole request. Host names match exactly,
    /// never by suffix, and never match an IP address.
    pub fn covers(&self, requested: &Self) -> bool {
        match (&self.0, &requested.0) {
            (Kind::Net(allowed), Kind::Net(net)) => allowed.contains(net),
            (Kind::Net(allowed), Kind::Ip(ip)) => allowed.contains(ip),
            (allowed, requested) => allowed == requested,
        }
    }

    /// Whether this is a name, whose address could change, rather than an address.
    pub fn is_host_name(&self) -> bool {
        matches!(self.0, Kind::Host(_))
    }

    /// Whether this is certainly inside a private range: this machine, or a
    /// home or company network. A name isn't, because it could point anywhere.
    pub fn is_private(&self) -> bool {
        let address = match &self.0 {
            Kind::Ip(ip) => *ip,
            // Private ranges are wider than the widest network accepted here,
            // so a network is inside one exactly when its first address is.
            Kind::Net(net) => net.network(),
            Kind::Host(_) => return false,
        };
        match address {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
            }
        }
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return unicast(ip.to_canonical()).map(|ip| Self(Kind::Ip(ip)));
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return network(net);
        }
        host_name(s)
            .map(|h| Self(Kind::Host(h)))
            .ok_or_else(|| TargetError::Malformed(s.to_owned()))
    }
}

fn unicast(ip: IpAddr) -> Result<IpAddr, TargetError> {
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_unspecified() || ip.is_multicast() || broadcast {
        return Err(TargetError::NotUnicast(ip.to_string()));
    }
    Ok(ip)
}

fn network(net: IpNet) -> Result<Target, TargetError> {
    if net.addr() != net.network() {
        return Err(TargetError::HostBitsSet(net));
    }
    if net.prefix_len() == net.max_prefix_len() {
        return unicast(net.addr().to_canonical()).map(|ip| Target(Kind::Ip(ip)));
    }
    let min = match net {
        IpNet::V4(_) => MIN_PREFIX_V4,
        IpNet::V6(_) => MIN_PREFIX_V6,
    };
    if net.prefix_len() < min {
        return Err(TargetError::TooWide(net));
    }
    if net.addr().is_multicast() {
        return Err(TargetError::NotUnicast(net.to_string()));
    }
    Ok(Target(Kind::Net(net)))
}

/// Lower-cases a DNS name and drops one trailing dot. `None` if it isn't one.
fn host_name(s: &str) -> Option<String> {
    let name = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    let labels_ok = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    // Browsers and curl treat a name whose last label is a number as an IPv4 address.
    let last = name.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    (name.len() <= 253 && labels_ok && !numeric).then_some(name)
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Kind::Net(net) => net.fmt(f),
            Kind::Ip(ip) => ip.fmt(f),
            Kind::Host(host) => f.write_str(host),
        }
    }
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}
