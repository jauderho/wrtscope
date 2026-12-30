//! Reads the statistics that `ping -q` prints, from busybox or iputils.

use serde_json::Value;

/// What one ping command measured.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ping {
    /// At least 1.
    pub sent: u32,
    /// At most `sent`.
    pub received: u32,
    /// Finite and not negative. `None` when no round-trip time is printed.
    pub avg_ms: Option<f64>,
}

/// The ping sent nothing, because the router had no route: busybox or iputils.
#[must_use]
pub fn no_route(body: &Value) -> bool {
    let text = body.get("stderr").and_then(Value::as_str);
    text.is_some_and(|t| t.contains("Network unreachable") || t.contains("Network is unreachable"))
}

/// The reply of `file exec`. `None` when the statistics cannot be read.
#[must_use]
pub fn parse(body: &Value) -> Option<Ping> {
    let out = body.get("stdout")?.as_str()?;
    let mut counts = out
        .lines()
        .find(|line| line.contains(" packets transmitted, "))?
        .split(", ");
    let sent: u32 = counts
        .next()?
        .strip_suffix(" packets transmitted")?
        .parse()
        .ok()?;
    let second = counts.next()?.strip_suffix(" received")?;
    let received: u32 = second
        .strip_suffix(" packets")
        .unwrap_or(second)
        .parse()
        .ok()?;
    if sent == 0 || received > sent {
        return None;
    }
    let times = out.lines().find_map(|line| {
        line.strip_prefix("round-trip min/avg/max = ")
            .or_else(|| line.strip_prefix("rtt min/avg/max/mdev = "))
    });
    let avg_ms = match times {
        Some(times) => {
            let avg: f64 = times.split('/').nth(1)?.parse().ok()?;
            Some(avg).filter(|a| a.is_finite() && *a >= 0.0)?.into()
        }
        None => None,
    };
    Some(Ping {
        sent,
        received,
        avg_ms,
    })
}
