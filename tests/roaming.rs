//! The roaming metrics: what counts, which hours count, and what a moving client changes.

#[cfg(test)]
mod t {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};
    use wrtscope::events::{LogRead, ParsedLog, advance};
    use wrtscope::metrics::{Metric, Point, Stat, Values, roaming};
    use wrtscope::types::Mac;

    const S: u64 = 1000;
    const HOUR: u64 = 3600 * S;
    /// 2026-01-08T00:00:00Z.
    const T0: u64 = 1_767_830_400_000;
    const PHONE: &str = "02:00:00:00:00:01";
    const LAPTOP: &str = "02:00:00:00:00:02";

    /// A complete log from `T0` for three hours, with these connections. `gap_at` is a time at which
    /// entries were lost.
    fn log(name: &str, connects: &[(u64, &str)], gap_at: Option<u64>) -> ParsedLog {
        let mut entries: Vec<(u64, String)> = vec![(T0, "cron: start".to_string())];
        entries.extend(
            connects
                .iter()
                .map(|(at, mac)| (T0 + at, format!("hostapd: w0: AP-STA-CONNECTED {mac} x"))),
        );
        let mut id = 0;
        let mut batches = Vec::new();
        let mut newest: Option<Value> = None;
        let middle = gap_at.map_or(T0 + 3 * HOUR - 1, |at| T0 + at);
        for (from, to, lost) in [
            (0, middle, 0),
            (middle, T0 + 3 * HOUR, u64::from(gap_at.is_some())),
        ] {
            id += lost * 100;
            let mut rows: Vec<Value> = Vec::new();
            if lost > 0 {
                id += 1;
                rows.push(json!({"id": id, "time": from, "priority": 30, "msg": "cron: a"}));
            } else {
                // The newest entry of the read before is still in the buffer.
                rows.extend(newest.take());
            }
            for (at, msg) in entries.iter().filter(|(at, _)| (from..to).contains(at)) {
                id += 1;
                rows.push(json!({"id": id, "time": at, "priority": 30, "msg": msg}));
            }
            id += 1;
            rows.push(json!({"id": id, "time": to - 1, "priority": 30, "msg": "cron: end"}));
            newest = rows.last().cloned();
            let read = LogRead::new(&json!({ "log": rows }), to, None, Some(0)).unwrap();
            batches.push(advance(batches.last(), name, "c", read).unwrap());
        }
        wrtscope::events::DeviceLog {
            name: name.to_string(),
            batches,
        }
        .parsed(0)
    }

    /// Seen in a snapshot in the middle of each of these hours.
    fn seen(clients: &[(&str, &[u64])]) -> Values {
        clients
            .iter()
            .map(|(mac, hours)| {
                let points = hours.iter().map(|h| {
                    let at = T0 + h * HOUR + HOUR / 2;
                    Point {
                        from_ms: at,
                        at_ms: at,
                        value: -60.0,
                    }
                });
                ((*mac).to_string(), points.collect())
            })
            .collect()
    }

    fn of(
        metric: Metric,
        present: &Values,
        logs: &[ParsedLog],
        moving: &[&str],
        subject: &str,
    ) -> Vec<(u64, f64)> {
        let moving: BTreeSet<Mac> = moving.iter().map(|m| Mac::parse(m).unwrap()).collect();
        let found = roaming(metric, present, logs, &moving);
        let points = found.get(subject).cloned().unwrap_or_default();
        points
            .iter()
            .map(|p| {
                assert_eq!(p.at_ms - p.from_ms, HOUR);
                ((p.from_ms - T0) / HOUR, p.value)
            })
            .collect()
    }

    /// The phone is on ap-one, visits ap-two for 60 s, and later for 61 s, all in the first hour.
    fn visits(gap: Option<u64>) -> Vec<ParsedLog> {
        let one = [
            (10 * S, PHONE),
            (160 * S, PHONE),
            (361 * S, PHONE),
            (20 * S, LAPTOP),
        ];
        let two = [(100 * S, PHONE), (300 * S, PHONE)];
        let mut one = one.to_vec();
        one.sort_unstable();
        vec![log("ap-one", &one, None), log("ap-two", &two, gap)]
    }

    #[test]
    fn only_a_fast_return_is_a_short_visit() {
        let logs = visits(None);
        let present = seen(&[(PHONE, &[0, 1, 2]), (LAPTOP, &[0, 1])]);
        let get = |metric, subject| of(metric, &present, &logs, &[], subject);
        assert_eq!(
            get(Metric::ClientRoams, PHONE),
            [(0, 4.0), (1, 0.0), (2, 0.0)]
        );
        assert_eq!(
            get(Metric::ClientShortVisits, PHONE),
            [(0, 1.0), (1, 0.0), (2, 0.0)]
        );
        // It was not there in the last hour.
        assert_eq!(get(Metric::ClientRoams, LAPTOP), [(0, 0.0), (1, 0.0)]);
        // It counts for the device that was visited.
        assert_eq!(
            get(Metric::DeviceShortVisits, "ap-two"),
            [(0, 1.0), (1, 0.0), (2, 0.0)]
        );
        assert_eq!(
            get(Metric::DeviceShortVisits, "ap-one"),
            [(0, 0.0), (1, 0.0), (2, 0.0)]
        );
    }

    #[test]
    fn a_moving_client_does_not_count_for_a_device() {
        let logs = visits(None);
        let present = seen(&[(PHONE, &[0, 1, 2]), (LAPTOP, &[0, 1])]);
        let device =
            |moving: &[&str]| of(Metric::DeviceShortVisits, &present, &logs, moving, "ap-two");
        // Only the hours of the laptop are left.
        assert_eq!(device(&[PHONE]), [(0, 0.0), (1, 0.0)]);
        // Nobody is left, which is not the same as no visit.
        assert!(device(&[PHONE, LAPTOP]).is_empty());
        let own = of(Metric::ClientShortVisits, &present, &logs, &[PHONE], PHONE);
        assert_eq!(own[0], (0, 1.0));
    }

    #[test]
    fn missing_data_is_not_zero() {
        let present = seen(&[(PHONE, &[0, 1, 2])]);
        for metric in [Metric::ClientRoams, Metric::ClientShortVisits] {
            // A gap in the log of any access point.
            let hours: Vec<u64> = of(metric, &present, &visits(Some(HOUR + 5 * S)), &[], PHONE)
                .iter()
                .map(|(hour, _)| *hour)
                .collect();
            assert_eq!(hours, [0, 2]);
            // The roams of an hour are not all known when it has a gap after them.
            let part = of(metric, &present, &visits(Some(2000 * S)), &[], PHONE);
            assert_eq!(part, [(1, 0.0), (2, 0.0)]);
            // One access point, or no log.
            assert!(of(metric, &present, &visits(None)[..1], &[], PHONE).is_empty());
            assert!(of(metric, &present, &[], &[], PHONE).is_empty());
        }
        // A client that no snapshot shows has a value for the hours of its roams only.
        let logs = visits(None);
        let none = Values::new();
        assert_eq!(
            of(Metric::ClientRoams, &none, &logs, &[], PHONE),
            [(0, 4.0)]
        );
        assert!(of(Metric::ClientRoams, &none, &logs, &[], LAPTOP).is_empty());
        // A device without connections, such as a switch, is not needed.
        let mut with_switch = visits(None);
        with_switch.push(log("switch", &[], Some(5 * S)));
        assert_eq!(
            of(Metric::ClientRoams, &none, &with_switch, &[], PHONE).len(),
            1
        );
        // Another metric has no value here.
        assert!(roaming(Metric::Cpu, &present, &logs, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn the_mean_shows_a_rare_count() {
        let rare = [0.0, 0.0, 0.0, 6.0];
        assert_eq!(Stat::Median.of(rare), Some(0.0));
        assert_eq!(Stat::Mean.of(rare), Some(1.5));
        assert_eq!(Stat::Mean.of([1.0, f64::NAN]), Some(1.0));
        assert_eq!(Stat::Mean.of([]), None);
    }
}
