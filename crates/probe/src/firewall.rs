//! The firewall test: one ordinary connection attempt to each port of a short
//! list, compared with what the owner expects.
//!
//! What comes back proves less than most people think, and the result says so:
//! a refused connection doesn't show who refused it, and silence can also mean
//! that the computer is off.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use sentinel_governance::{JobPermit, Limits, TestType};
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::running::Running;

/// The most ports in one test. For more, a port scan is the right tool.
pub const MOST_PORTS: usize = 50;
/// How long to wait for an answer. Windows takes two seconds to report that a
/// connection was refused, because it asks again first.
pub const PATIENCE: Duration = Duration::from_secs(4);
/// The content of a UDP packet, so that whoever finds it knows what it was.
pub const LABEL: &[u8] = b"Sentinel-RT firewall test";

pub type Slot = crate::running::Slot<FirewallTest>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Such as `443` or `53/udp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Port {
    pub number: u16,
    pub protocol: Protocol,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expected {
    Open,
    Blocked,
}

/// What came back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    /// Something accepted the connection, or answered the packet.
    Open,
    /// Something answered that there is nothing to talk to.
    Refused,
    /// A router or firewall answered that there is no way through.
    NoWay,
    Silence,
    /// This computer didn't let the packet out.
    NotSent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    AsExpected,
    NotAsExpected,
    Unclear,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tried {
    #[serde(flatten)]
    pub port: Port,
    pub expected: Expected,
    pub seen: Seen,
    pub verdict: Verdict,
    /// What that proves, and what it doesn't.
    pub means: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallTest {
    pub target: IpAddr,
    /// The address it came from. Another computer may get other answers.
    pub from: Option<IpAddr>,
    /// The target is this very computer, whose firewall hardly looks at such connections.
    pub this_computer: bool,
    /// At least one answer came from there, so the way is not simply cut.
    pub answered: bool,
    pub tried: Vec<Tried>,
}

impl FirewallTest {
    pub fn count(&self, verdict: Verdict) -> usize {
        self.tried.iter().filter(|t| t.verdict == verdict).count()
    }
}

/// Which ports to try, and what should happen there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan(BTreeMap<Port, Expected>);

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("{0:?} is not a port; write a number such as 443, or 53/udp")]
    NotAPort(String),
    #[error("name at least one port")]
    Empty,
    #[error("a firewall test tries at most {MOST_PORTS} ports; for more, use a port scan")]
    TooMany,
    #[error("{0} can't be both open and blocked")]
    Both(Port),
}

impl Plan {
    /// Ports that should be open, and ports that should be blocked.
    pub fn new(open: &[String], blocked: &[String]) -> Result<Self, PlanError> {
        let mut plan = BTreeMap::new();
        for (list, expected) in [(open, Expected::Open), (blocked, Expected::Blocked)] {
            for text in list {
                let port: Port = text.parse()?;
                if plan.insert(port, expected).is_some_and(|before| before != expected) {
                    return Err(PlanError::Both(port));
                }
            }
        }
        match plan.len() {
            0 => Err(PlanError::Empty),
            n if n > MOST_PORTS => Err(PlanError::TooMany),
            _ => Ok(Self(plan)),
        }
    }

    /// The longest this can take within these limits.
    pub fn longest(&self, limits: Limits) -> Duration {
        let ports = u32::try_from(self.0.len()).unwrap_or(u32::MAX);
        let rounds = ports.div_ceil(limits.concurrency.max(1));
        PATIENCE * rounds + Duration::from_secs(1) * ports / limits.rps.max(1)
    }
}

impl FromStr for Port {
    type Err = PlanError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let wrong = || PlanError::NotAPort(text.to_owned());
        let (number, protocol) = text.trim().split_once('/').unwrap_or((text.trim(), "tcp"));
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return Err(wrong()),
        };
        // "+443" would be read as a number too.
        let digits = number.bytes().all(|b| b.is_ascii_digit());
        let number = number.parse().ok().filter(|n| *n > 0 && digits).ok_or_else(wrong)?;
        Ok(Self { number, protocol })
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = if self.protocol == Protocol::Udp { "udp" } else { "tcp" };
        write!(f, "{}/{protocol}", self.number)
    }
}

/// Starts the test. Use inside `PolicyEngine::run`, which is what stops it.
pub fn launch(permit: &JobPermit, plan: &Plan, slot: Slot) -> io::Result<Running> {
    let refuse = |why: &str| Err(io::Error::new(ErrorKind::InvalidInput, why));
    if permit.job().test_type != TestType::FirewallTest {
        return refuse("this permit is not for a firewall test");
    }
    let Ok(target) = permit.target().to_string().parse::<IpAddr>() else {
        return refuse("a firewall test needs one IP address, not a network or a name");
    };
    Running::start(test(target, plan.clone(), permit.limits()), slot)
}

async fn test(target: IpAddr, plan: Plan, limits: Limits) -> FirewallTest {
    let (begin, pause) = (Instant::now(), Duration::from_secs(1) / limits.rps.max(1));
    let at_once = Arc::new(Semaphore::new(usize::try_from(limits.concurrency).unwrap_or(1).max(1)));
    let mut attempts = JoinSet::new();
    for (n, (port, expected)) in (0_u32..).zip(plan.0) {
        let at_once = at_once.clone();
        attempts.spawn(async move {
            sleep_until(begin + pause * n).await;
            // Held until the answer is there. It is never closed.
            let _turn = at_once.acquire_owned().await;
            let address = SocketAddr::new(target, port.number);
            let (seen, from) = match port.protocol {
                Protocol::Tcp => connect(address).await,
                Protocol::Udp => send(address).await,
            };
            (port, expected, seen, from)
        });
    }
    let mut answers = attempts.join_all().await;
    answers.sort_by_key(|(port, ..)| *port);

    let from = answers.iter().find_map(|(.., from)| *from);
    let answered = answers.iter().any(|(_, _, seen, _)| matches!(seen, Seen::Open | Seen::Refused));
    let tried = answers.into_iter().map(|(port, expected, seen, _)| {
        let (verdict, means) = judge(port.protocol, expected, seen, answered);
        Tried { port, expected, seen, verdict, means: means.into() }
    });
    FirewallTest {
        target,
        from,
        this_computer: target.is_loopback() || from == Some(target),
        answered,
        tried: tried.collect(),
    }
}

/// Opens a connection and closes it again, without sending anything.
async fn connect(address: SocketAddr) -> (Seen, Option<IpAddr>) {
    match timeout(PATIENCE, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => (Seen::Open, stream.local_addr().ok().map(|a| a.ip())),
        Ok(Err(e)) => (seen(&e), None),
        Err(_) => (Seen::Silence, None),
    }
}

/// Sends one packet, and a second one if nothing comes back.
async fn send(address: SocketAddr) -> (Seen, Option<IpAddr>) {
    let any: IpAddr = if address.is_ipv4() { [0; 4].into() } else { [0; 16].into() };
    let socket = async {
        let socket = UdpSocket::bind((any, 0)).await?;
        // Connected, so that only answers from there count, refusals too.
        socket.connect(address).await?;
        io::Result::Ok(socket)
    };
    let socket = match socket.await {
        Ok(socket) => socket,
        Err(e) => return (seen(&e), None),
    };
    let from = socket.local_addr().ok().map(|a| a.ip());
    for _ in 0..2 {
        if let Err(e) = socket.send(LABEL).await {
            return (seen(&e), from);
        }
        match timeout(PATIENCE / 2, socket.recv(&mut [0; 1500])).await {
            Ok(Ok(_)) => return (Seen::Open, from),
            Ok(Err(e)) => return (seen(&e), from),
            Err(_) => {}
        }
    }
    (Seen::Silence, from)
}

fn seen(error: &io::Error) -> Seen {
    match error.kind() {
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => Seen::Refused,
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => Seen::NoWay,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => Seen::Silence,
        _ => Seen::NotSent,
    }
}

/// What an answer proves. `answered` says whether anything came back from
/// there at all, on any port.
fn judge(
    protocol: Protocol,
    expected: Expected,
    seen: Seen,
    answered: bool,
) -> (Verdict, &'static str) {
    use Expected::{Blocked, Open};
    use Verdict::{AsExpected, NotAsExpected, Unclear};
    match (protocol, expected, seen) {
        (_, Open, Seen::Open) => (AsExpected, "It is open."),
        (_, Blocked, Seen::Open) => {
            (NotAsExpected, "It is open from here, although it should be blocked.")
        }
        (_, _, Seen::NotSent) => (
            Unclear,
            "This computer didn't let the packet out, so it says nothing about the other side. Its own firewall may be the reason.",
        ),
        (_, Open, Seen::Refused) => (
            NotAsExpected,
            "Something answered that nobody is listening. Either the program isn't running there, or a firewall refuses for it.",
        ),
        (Protocol::Tcp, Blocked, Seen::Refused) => (
            Unclear,
            "Nobody gets in now. But a refusal looks the same from a firewall and from a computer where no program listens. If one starts there later, it may be open.",
        ),
        (Protocol::Udp, Blocked, Seen::Refused) => (
            Unclear,
            "An answer came back that nobody is listening. So the packet probably reached the computer, and was not blocked before it.",
        ),
        (_, Blocked, Seen::NoWay) => {
            (AsExpected, "A router or firewall said that there is no way through.")
        }
        (_, Open, Seen::NoWay) => {
            (NotAsExpected, "A router or firewall said that there is no way through.")
        }
        (Protocol::Udp, _, Seen::Silence) => (
            Unclear,
            "No answer. An open UDP port that ignores the packet and a blocked one look the same. The firewall's own log can tell.",
        ),
        (Protocol::Tcp, Open, Seen::Silence) => {
            (NotAsExpected, "No answer. A firewall drops it, or the computer can't be reached.")
        }
        (Protocol::Tcp, Blocked, Seen::Silence) if answered => (
            AsExpected,
            "No answer, while other ports of the same computer do answer. Something blocks it.",
        ),
        (Protocol::Tcp, Blocked, Seen::Silence) => (
            Unclear,
            "No answer, but no other port answered either. The computer may simply be off. Add a port that must be open, to prove that the way there works.",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn plan(open: &[&str], blocked: &[&str]) -> Result<Plan, PlanError> {
        let own = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        Plan::new(&own(open), &own(blocked))
    }

    #[test]
    fn an_error_says_what_happened_on_the_way() {
        let seen = |kind: ErrorKind| super::seen(&kind.into());
        for (kind, expected) in [
            (ErrorKind::ConnectionRefused, Seen::Refused),
            (ErrorKind::ConnectionReset, Seen::Refused),
            (ErrorKind::HostUnreachable, Seen::NoWay),
            (ErrorKind::NetworkUnreachable, Seen::NoWay),
            (ErrorKind::TimedOut, Seen::Silence),
            (ErrorKind::PermissionDenied, Seen::NotSent),
        ] {
            assert_eq!(seen(kind), expected, "{kind:?}");
        }
    }

    #[test]
    fn reads_ports_as_people_write_them() {
        let text = |s: &str| s.parse::<Port>().unwrap().to_string();
        assert_eq!(text("443"), "443/tcp");
        assert_eq!(text(" 53/UDP "), "53/udp");
        for wrong in ["", "0", "65536", "+443", "-1", "https", "80/sctp", "1-1000", "80,443"] {
            assert!(wrong.parse::<Port>().is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn a_plan_is_short_and_makes_sense() {
        assert_eq!(plan(&[], &[]), Err(PlanError::Empty));
        assert!(matches!(plan(&["443"], &["443/tcp"]), Err(PlanError::Both(_))));
        assert!(
            plan(&["443", "443"], &["443/udp"]).is_ok(),
            "twice the same, and another protocol"
        );
        let many: Vec<_> = (1..=51).map(|n: u32| n.to_string()).collect();
        assert_eq!(Plan::new(&many, &[]), Err(PlanError::TooMany));
        assert!(Plan::new(&many[..50], &[]).is_ok());
    }

    #[test]
    fn knows_how_long_it_can_take() {
        let limits = |rps, concurrency| Limits { duration_secs: 600, rps, concurrency };
        let fifty: Vec<_> = (1..=50).map(|n: u32| n.to_string()).collect();
        let plan = Plan::new(&fifty, &[]).unwrap();
        assert_eq!(plan.longest(limits(100, 20)), Duration::from_millis(12_500));
        assert_eq!(plan.longest(limits(1, 1)), Duration::from_secs(250));
    }

    #[test]
    fn silence_proves_a_block_only_if_the_computer_is_there() {
        let verdict = |answered| judge(Protocol::Tcp, Expected::Blocked, Seen::Silence, answered).0;
        assert_eq!(verdict(true), Verdict::AsExpected);
        assert_eq!(verdict(false), Verdict::Unclear);
    }

    #[test]
    fn never_calls_a_port_fine_without_proof() {
        for answered in [true, false] {
            for (seen, expected) in [
                (Seen::Refused, Expected::Blocked),
                (Seen::NotSent, Expected::Blocked),
                (Seen::NotSent, Expected::Open),
            ] {
                let (verdict, means) = judge(Protocol::Tcp, expected, seen, answered);
                assert_eq!(verdict, Verdict::Unclear, "{seen:?}: {means}");
            }
            let (silent, _) = judge(Protocol::Udp, Expected::Blocked, Seen::Silence, answered);
            assert_eq!(silent, Verdict::Unclear);
        }
    }
}
