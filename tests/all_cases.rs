//! Rules that hold for each case, tried on all short sequences of what can happen, and not only on
//! examples. A failed case prints its steps.

#[cfg(test)]
mod t {
    use serde_json::{Value, json};
    use wrtscope::events::{Batch, DeviceLog, LogRead, advance, roams};
    use wrtscope::types::Mac;

    /// 2026-01-01T00:00:00Z.
    const T0: u64 = 1_767_225_600_000;
    const MIN: u64 = 60_000;

    /// Each list of `length` numbers below `base`.
    fn lists(base: usize, length: u32) -> impl Iterator<Item = Vec<usize>> {
        (0..base.pow(length)).map(move |mut n| {
            let digit = |_| {
                let digit = n % base;
                n /= base;
                digit
            };
            (0..length).map(digit).collect()
        })
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Step {
        Log,
        Read,
        Reboot,
        /// Only the log service starts again.
        Restart,
    }

    /// The log service: it numbers the lines from 0, and keeps the newest ones.
    struct Service {
        kept: Vec<(u64, u64)>,
        next: u64,
        boot_ms: u64,
    }

    /// Plays `steps`, one each minute. Gives the recorded log, and the time of each line.
    fn play(steps: &[Step], keeps: usize, knows_boot: bool) -> (DeviceLog, Vec<u64>) {
        let mut service = Service {
            kept: Vec::new(),
            next: 0,
            boot_ms: T0,
        };
        let (mut truth, mut batches) = (Vec::new(), Vec::<Batch>::new());
        for (now, step) in (1..).map(|n| T0 + n * MIN).zip(steps) {
            match step {
                Step::Log => {
                    service.kept.push((service.next, now));
                    service.next += 1;
                    truth.push(now);
                    if service.kept.len() > keeps {
                        service.kept.remove(0);
                    }
                }
                Step::Reboot | Step::Restart => {
                    let booted = *step == Step::Reboot;
                    service = Service {
                        kept: Vec::new(),
                        next: 0,
                        boot_ms: if booted { now } else { service.boot_ms },
                    }
                }
                Step::Read => {
                    let rows: Vec<Value> = service
                        .kept
                        .iter()
                        .map(|(id, at)| json!({"id": id, "time": at, "priority": 30, "msg": "x"}))
                        .collect();
                    let boot = knows_boot.then_some(service.boot_ms);
                    let read = LogRead::new(&json!({"log": rows}), now, boot, Some(0)).unwrap();
                    batches.push(advance(batches.last(), "ap", "c", read).unwrap());
                }
            }
        }
        let name = "ap".to_string();
        (DeviceLog { name, batches }, truth)
    }

    /// What the recorded log claims is true.
    fn log_problem(log: &DeviceLog, truth: &[u64]) -> Option<String> {
        let mut recorded: Vec<u64> = Vec::new();
        for entry in log.batches.iter().flat_map(|b| &b.entries) {
            recorded.push(entry.at_ms?);
        }
        if let Some(at) = recorded.iter().find(|at| !truth.contains(at)) {
            return Some(format!("{at} never was"));
        }
        if !recorded.is_sorted_by(|a, b| a < b) {
            return Some("a line is there two times, or in another order".to_string());
        }
        let lost = truth.iter().filter(|at| !recorded.contains(at));
        for at in lost {
            if log.proven().iter().any(|(a, b)| a <= at && at <= b) {
                let minute = (at - T0) / MIN;
                return Some(format!(
                    "the line of minute {minute} is lost, in a proven time"
                ));
            }
        }
        None
    }

    #[test]
    fn a_log_with_a_lost_line_is_never_called_complete() {
        for keeps in [1, 2, 3] {
            for list in lists(4, 7) {
                let all = [Step::Log, Step::Read, Step::Reboot, Step::Restart];
                let steps: Vec<Step> = list.iter().map(|n| all[*n]).collect();
                for knows_boot in [true, false] {
                    let (log, truth) = play(&steps, keeps, knows_boot);
                    let problem = log_problem(&log, &truth);
                    let case = format!("keeps {keeps} lines, knows the boot: {knows_boot}");
                    assert_eq!(problem, None, "{steps:?}, {case}");
                }
            }
        }
    }

    const PHONE: &str = "02:00:00:00:00:01";
    /// Times between two connections, in ms.
    const WAITS: [u64; 5] = [1_000, 2_500, 4_000, 30_000, 120_000];

    /// One device: its lines without those in `hole`, and its clock is `off` ms wrong.
    fn device(
        name: usize,
        lines: &[(u64, String)],
        hole: Option<(u64, u64)>,
        off: i64,
    ) -> DeviceLog {
        let end = T0 + 60 * MIN;
        let spans = match hole {
            Some((from, to)) => vec![(T0, from), (to, end)],
            None => vec![(T0, end)],
        };
        let batch = |(from, to): (u64, u64)| {
            let mut rows = vec![json!({"id": 0, "time": from, "priority": 30, "msg": "cron: x"})];
            let inside = lines.iter().filter(|(at, _)| (from..to).contains(at));
            rows.extend((1..).zip(inside).map(|(id, (at, msg))| {
                let at = at.checked_add_signed(off).unwrap();
                json!({"id": id, "time": at, "priority": 30, "msg": msg})
            }));
            let read = LogRead::new(&json!({"log": rows}), to, Some(from), Some(0)).unwrap();
            advance(None, "ap", "c", read).unwrap()
        };
        DeviceLog {
            name: name.to_string(),
            batches: spans.into_iter().map(batch).collect(),
        }
    }

    /// A client connects `times` times. Each time is one of `devices` and one of `WAITS` later.
    /// `holes` has the time of each device that is not in its log.
    fn try_roams(devices: usize, times: u32, holes: [Option<(u64, u64)>; 3]) {
        let holes = holes.map(|h| h.map(|(a, b)| (T0 + MIN + a, T0 + MIN + b)));
        let complete = holes == [None; 3];
        let client = Mac::parse(PHONE).unwrap();
        let off = [-900, 900, 0];
        for list in lists(devices * WAITS.len(), times) {
            let mut at = T0 + MIN;
            let mut truth: Vec<(u64, usize)> = Vec::new();
            for n in &list {
                at += WAITS[n / devices];
                truth.push((at, n % devices));
            }
            let logs = (0..devices).map(|d| {
                let here = truth.iter().filter(|(_, on)| *on == d);
                let line = |at: u64| (at, format!("hostapd: w0: AP-STA-CONNECTED {PHONE}"));
                let lines: Vec<(u64, String)> = here.map(|(at, _)| line(*at)).collect();
                device(d, &lines, holes[d], off[d]).parsed(0)
            });
            let found = roams(&logs.collect::<Vec<_>>()).remove(&client);
            let found = found.unwrap_or_default();
            let found: Vec<(u64, usize, usize)> = found
                .chains
                .iter()
                .flatten()
                .map(|r| {
                    (
                        r.at_ms.checked_add_signed(-off[r.to]).unwrap(),
                        r.from,
                        r.to,
                    )
                })
                .collect();
            let real: Vec<(u64, usize, usize)> = truth
                .windows(2)
                .filter(|w| w[0].1 != w[1].1)
                .map(|w| (w[1].0, w[0].1, w[1].1))
                .collect();
            for roam in &found {
                assert!(real.contains(roam), "no {roam:?}: {truth:?}, {holes:?}");
            }
            // ORDER_MS and the 1.8 s between the clocks. Then the order is known.
            let apart = truth.windows(2).all(|w| w[1].0 - w[0].0 > 3_800);
            if apart && complete {
                assert_eq!(found, real, "{truth:?}");
            }
        }
    }

    #[test]
    fn each_reported_roam_happened_and_none_is_left_out() {
        try_roams(2, 4, [None; 3]);
        try_roams(3, 4, [None; 3]);
    }

    #[test]
    fn no_roam_is_made_up_across_a_gap() {
        let (short, long) = (Some((20_000, 50_000)), Some((31_000, 200_000)));
        for holes in [[short, None, None], [None, long, None], [long, short, None]] {
            try_roams(2, 4, holes);
        }
    }
}
