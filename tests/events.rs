//! Reads of the system log: gaps, proven time, event lines, roams, labels and the store.

#[cfg(test)]
mod t {
    use serde_json::{Value, json};
    use wrtscope::events::{
        Batch, DeviceLog, EVENT_SCHEMA, Entry, Event, Gap, LogRead, NO_LOGIN_LIMITS, Origin, Roam,
        advance, origin, parse, roams, until,
    };
    use wrtscope::store::Store;
    use wrtscope::types::{Mac, Site};

    /// 2026-01-01T00:00:00Z.
    const T0: u64 = 1_767_225_600_000;
    const MIN: u64 = 60_000;
    const PHONE: &str = "02:00:00:00:00:01";
    const LOGIN: &str = "dropbear[12]: Pubkey auth succeeded for 'root' with ssh-ed25519 key \
                         SHA256:abc from 192.0.2.7:50000";

    fn row(id: u64, time_ms: u64, msg: &str) -> Value {
        json!({"id": id, "time": time_ms, "priority": 30, "source": 1, "msg": msg})
    }

    /// Entries `ids`, one each second, ending just before `read_ms`.
    fn rows(ids: std::ops::Range<u64>, read_ms: u64) -> Vec<Value> {
        let end = ids.end;
        ids.map(|id| row(id, read_ms - (end - id) * 1000, &format!("cron: {id}")))
            .collect()
    }

    /// As `rows`, after the newest entry of a read at `before_ms`, which is still in the buffer.
    fn more(ids: std::ops::Range<u64>, before_ms: u64, read_ms: u64) -> Vec<Value> {
        let mut all = rows(ids.start - 1..ids.start, before_ms);
        all.extend(rows(ids, read_ms));
        all
    }

    fn read(rows: Vec<Value>, read_ms: u64) -> LogRead {
        LogRead::new(
            &json!({ "log": rows }),
            read_ms,
            Some(T0 - 60 * MIN),
            Some(0),
        )
        .unwrap()
    }

    fn next(before: Option<&Batch>, read: LogRead) -> Batch {
        advance(before, "ap", "c", read).unwrap()
    }

    fn ids(batch: &Batch) -> Vec<u64> {
        batch.entries.iter().map(|e| e.id).collect()
    }

    fn log(name: &str, batches: Vec<Batch>) -> DeviceLog {
        DeviceLog {
            name: name.to_string(),
            batches,
        }
    }

    #[test]
    fn a_read_continues_the_one_before() {
        let first = next(None, read(rows(10..20, T0), T0));
        assert_eq!(first.gap, None);
        assert_eq!(first.covers_from_ms, T0 - 10_000);
        assert_eq!(first.buffer_ms, Some(10_000));
        // Entries are new, and nothing is new.
        for (range, new) in [(15..25, 5), (19..25, 5), (15..20, 0)] {
            let at = T0 + 2 * MIN;
            let mut all = rows(range, at);
            for row in &mut all {
                if row["id"].as_u64().unwrap() < 20 {
                    row["time"] = json!(T0 - (20 - row["id"].as_u64().unwrap()) * 1000);
                }
            }
            let second = next(Some(&first), read(all, at));
            assert_eq!(second.gap, None);
            assert_eq!(second.covers_from_ms, T0);
            assert_eq!(second.entries.len(), new);
            assert!(ids(&second).iter().all(|id| *id >= 20));
            let log = log("ap", vec![first.clone(), second]);
            assert_eq!(log.proven(), [(T0 - 10_000, at)]);
        }
        assert!(advance(Some(&first), "ap", "c", read(rows(10..20, T0), T0)).is_none());
    }

    #[test]
    fn a_dropped_id_range_is_a_gap() {
        let first = next(None, read(rows(10..20, T0), T0));
        let at = T0 + 10 * MIN;
        let second = next(Some(&first), read(rows(23..30, at), at));
        assert_eq!(second.gap, Some(Gap::Lost { entries: 3 }));
        assert_eq!(second.covers_from_ms, at - 7000);
        let log = log("ap", vec![first, second]);
        assert_eq!(log.proven(), [(T0 - 10_000, T0), (at - 7000, at)]);
        assert!(log.covers(T0 - 10_000, T0) && log.covers(at - 7000, at));
        assert!(!log.covers(T0 - 1, at) && !log.covers(T0, at - 7000));
        assert!(!log.covers(T0 - 10_001, T0));
        // A gap counts also when it has no length.
        let mut touching = log;
        touching.batches[1].covers_from_ms = T0;
        assert_eq!(touching.proven(), [(T0 - 10_000, T0), (T0, at)]);
    }

    /// The ids can have started again and be exactly at the next one.
    #[test]
    fn the_next_id_without_the_last_entry_proves_nothing() {
        let first = next(None, read(rows(10..20, T0), T0));
        let at = T0 + 10 * MIN;
        let second = next(Some(&first), read(rows(20..25, at), at));
        assert_eq!(second.gap, Some(Gap::Lost { entries: 0 }));
        assert_eq!(second.covers_from_ms, at - 5000);
        assert_eq!(ids(&second), [20, 21, 22, 23, 24]);
    }

    /// The first entry of the log service is long after the start of the device.
    #[test]
    fn a_late_first_entry_does_not_cover_the_start_of_the_device() {
        let first = next(None, read(rows(10..20, T0), T0));
        let (boot, at) = (T0 + 5 * MIN, T0 + 10 * MIN);
        for (wait, covers) in [(MIN, boot), (MIN + 1, boot + MIN + 1)] {
            let body = json!({ "log": [row(0, boot + wait, "x: y")] });
            let read = LogRead::new(&body, at, Some(boot), Some(0)).unwrap();
            assert_eq!(next(Some(&first), read).covers_from_ms, covers);
        }
    }

    #[test]
    fn a_hole_or_a_bad_row_inside_a_read_is_a_gap() {
        let mut all = rows(10..20, T0);
        all[4] = json!({"id": 14, "msg": "no time"});
        let first = next(None, read(all, T0));
        assert_eq!(first.unreadable, 1);
        assert_eq!(first.gap, Some(Gap::Lost { entries: 1 }));
        assert_eq!(first.covers_from_ms, T0 - 5000);
        assert_eq!(first.entries.len(), 9);
    }

    /// When its buffer is full, the log service can put stale rows before the oldest entry.
    #[test]
    fn stale_rows_before_the_oldest_entry_are_not_entries() {
        let first = next(None, read(rows(10..20, T0), T0));
        let at = T0 + 2 * MIN;
        for stale in [&[976_695_354][..], &[809_115_714, 976_695_354], &[25]] {
            let mut all: Vec<Value> = stale.iter().map(|id| row(*id, at, "x: stale")).collect();
            all.extend(more(20..25, T0, at));
            let second = next(Some(&first), read(all.clone(), at));
            assert_eq!(second.gap, None, "{stale:?}");
            assert_eq!(second.covers_from_ms, T0);
            assert_eq!(ids(&second), [20, 21, 22, 23, 24]);
            assert_eq!(second.unreadable, stale.len() as u64);
            assert_eq!(second.buffer_ms, Some(2 * MIN + 1000));
            // Entries that are really lost are still counted.
            all.remove(stale.len() + 1);
            let second = next(Some(&first), read(all, at));
            assert_eq!(second.gap, Some(Gap::Lost { entries: 1 }));
        }
    }

    #[test]
    fn a_restart_is_a_gap() {
        let first = next(None, read(rows(10..20, T0), T0));
        let at = T0 + 10 * MIN;
        // Lower ids: the log service started again.
        let second = next(Some(&first), read(rows(0..5, at), at));
        assert_eq!(second.gap, Some(Gap::Restarted));
        assert_eq!(second.covers_from_ms, at - 5000);
        assert_eq!(ids(&second), [0, 1, 2, 3, 4]);
        // The new ids are already past the cursor, but entry 19 has another time.
        let second = next(Some(&first), read(rows(0..40, at), at));
        assert_eq!(second.gap, Some(Gap::Restarted));
        assert_eq!(second.entries.len(), 40);
        // An empty buffer, and the read after it.
        let empty = next(Some(&first), read(Vec::new(), at));
        assert_eq!(empty.gap, Some(Gap::Restarted));
        assert_eq!(empty.covers_from_ms, at);
        let zeros = json!({"msg": "", "id": 0, "priority": 0, "source": 0, "time": 0});
        assert_eq!(next(Some(&first), read(vec![zeros], at)), empty);
        let later = next(Some(&empty), read(rows(0..5, at + MIN), at + MIN));
        assert_eq!(later.gap, Some(Gap::Restarted));
    }

    #[test]
    fn a_reboot_is_a_gap_also_with_higher_ids() {
        let first = next(None, read(rows(10..20, T0), T0));
        let (boot, at) = (T0 + 5 * MIN, T0 + 10 * MIN);
        let mut again = rows(0..100, at);
        // Until the time sync, the clock of the device is wrong.
        for row in &mut again[..3] {
            row["time"] = json!(T0 - 9_000_000);
        }
        let body = json!({ "log": again });
        let second = next(
            Some(&first),
            LogRead::new(&body, at, Some(boot), Some(0)).unwrap(),
        );
        assert_eq!(second.gap, Some(Gap::Restarted));
        assert_eq!(second.covers_from_ms, boot);
        assert_eq!(second.entries[2].at_ms, None);
        assert!(second.entries[3].at_ms.is_some());
        assert_eq!(second.buffer_ms, None);
        // The start of the buffer is already lost: only the oldest entry counts.
        let body = json!({ "log": rows(50..100, at) });
        let second = next(
            Some(&first),
            LogRead::new(&body, at, Some(boot), Some(0)).unwrap(),
        );
        assert_eq!(second.gap, Some(Gap::Restarted));
        assert_eq!(second.covers_from_ms, at - 50_000);
    }

    #[test]
    fn times_are_corrected_or_unknown() {
        let place = |time: u64, skew: Option<i64>| {
            let body = json!({ "log": [row(1, time, "x: y")] });
            LogRead::new(&body, T0, Some(T0 - MIN), skew)
                .unwrap()
                .entries[0]
                .at_ms
        };
        assert_eq!(place(T0 - 5000, Some(3000)), Some(T0 - 8000));
        assert_eq!(place(T0 - 5000, Some(-3000)), Some(T0 - 2000));
        assert_eq!(place(T0 - 5000, None), None);
        assert_eq!(place(T0 - 3 * MIN, Some(0)), Some(T0 - 3 * MIN));
        assert_eq!(place(T0 - 3 * MIN - 1, Some(0)), None);
        assert_eq!(place(T0 + 2 * MIN, Some(0)), Some(T0));
        assert_eq!(place(T0 + 2 * MIN + 1, Some(0)), None);
        assert_eq!(place(0, Some(i64::MAX)), None);
        assert_eq!(place(u64::MAX, Some(i64::MIN)), None);
        // Without a skew, the read time is all that is proven.
        let body = json!({ "log": [row(1, T0, "x: y")] });
        let batch = next(None, LogRead::new(&body, T0, None, None).unwrap());
        assert_eq!(batch.covers_from_ms, T0);
        for bad in [json!({}), json!({"log": {}}), json!([]), Value::Null] {
            assert!(LogRead::new(&bad, T0, None, None).is_none());
        }
    }

    #[test]
    fn noise_is_counted_and_not_kept() {
        let lines = [
            "hostapd: wl1-ap0: BEACON-REQ-TX-STATUS 02:00:00:00:00:01 5 ack=1",
            "hostapd: wl1-ap0: BEACON-RESP-RX 02:00:00:00:00:01 171 00",
            "hostapd: wl1-ap0: BEACON-RESP-RX 02:00:00:00:00:01 171 00 0a0b0c",
            "other: wl1-ap0: BEACON-REQ-TX-STATUS",
            "hostapd: wl1-ap0: AP-STA-DISCONNECTED 02:00:00:00:00:01",
        ];
        let all = (0..).zip(lines).map(|(i, l)| row(i, T0, l)).collect();
        let batch = next(None, read(all, T0));
        assert_eq!((batch.skipped, ids(&batch)), (2, vec![2, 3, 4]));
        assert_eq!(batch.last.unwrap().id, 4);
        assert_eq!(batch.gap, None);
    }

    #[test]
    fn lines_that_are_read() {
        let ifname = |n: &str| wrtscope::types::IfName::parse(n).unwrap();
        let mac = || Mac::parse(PHONE).unwrap();
        let login = |user: &str, from: &str, how| Event::Login {
            user: user.to_string(),
            from: from.to_string(),
            how,
        };
        let written = |package: &str, removed| Event::Written {
            package: package.to_string(),
            removed,
        };
        let lost = |i: &str| Event::InterfaceLost {
            interface: i.to_string(),
        };
        for (line, event) in [
            (
                "hostapd: phy1-ap0: AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft",
                Some(Event::Connected {
                    ifname: ifname("phy1-ap0"),
                    mac: mac(),
                }),
            ),
            (
                "hostapd: wl1-ap0: AP-STA-DISCONNECTED 02:00:00:00:00:01",
                Some(Event::Disconnected {
                    ifname: ifname("wl1-ap0"),
                    mac: mac(),
                }),
            ),
            (
                "hostapd: phy0-ap0: DFS-RADAR-DETECTED freq=5500 ht_enabled=1 chan_offset=0",
                Some(Event::Radar {
                    ifname: ifname("phy0-ap0"),
                    mhz: Some(5500),
                }),
            ),
            (
                "hostapd: phy0-ap0: DFS-RADAR-DETECTED",
                Some(Event::Radar {
                    ifname: ifname("phy0-ap0"),
                    mhz: None,
                }),
            ),
            (LOGIN, Some(login("root", "192.0.2.7", "SSH"))),
            (
                "dropbear[1]: Password auth succeeded for 'root' from 2001:db8::7:50000",
                Some(login("root", "2001:db8::7", "SSH")),
            ),
            (
                "dropbear[1]: Auth succeeded with blank password for 'root' from 192.0.2.7:1",
                Some(login("root", "192.0.2.7", "SSH")),
            ),
            (
                "dispatcher.uc: luci: accepted login on /admin/status for root from 192.0.2.7",
                Some(login("root", "192.0.2.7", "LuCI")),
            ),
            (
                "uhttpd[9]: luci: accepted login on / for root from 192.0.2.7\n",
                Some(login("root", "192.0.2.7", "LuCI")),
            ),
            // The line of LuCI on 23.05.5 and 24.10.8. 25.12.7 has the program `dispatcher.uc`, as above.
            (
                "uhttpd[1149]: [info] luci: accepted login on /admin/system/system for root from 192.0.2.7",
                Some(login("root", "192.0.2.7", "LuCI")),
            ),
            (
                "uhttpd[1149]: [info] luci: failed login on / for root from 192.0.2.7",
                None,
            ),
            (
                "uhttpd[1149]: [warn] luci: accepted login on / for root from 192.0.2.7",
                None,
            ),
            (
                "login[88]: root login on 'ttyS0'",
                Some(login("root", "console", "console")),
            ),
            (
                "netifd: Interface 'wan' has link connectivity loss",
                Some(lost("wan")),
            ),
            (
                "netifd: Interface 'wan' has link connectivity loss ",
                Some(lost("wan")),
            ),
            ("netifd: Interface 'wan' is now down", Some(lost("wan"))),
            (
                "netifd: Interface 'wan' has lost the connection",
                Some(lost("wan")),
            ),
            // Lines of the audit helper on OpenWrt 23.05.5 and 25.12.7.
            (
                "inotifywait[2342]: wrtscope-audit MOVED_TO system",
                Some(written("system", false)),
            ),
            (
                "inotifywait[2342]: wrtscope-audit MODIFY wireless-old_1",
                Some(written("wireless-old_1", false)),
            ),
            (
                "inotifywait[2342]: wrtscope-audit DELETE audit_test",
                Some(written("audit_test", true)),
            ),
            ("inotifywait[2342]: wrtscope-audit MODIFY system.bak", None),
            ("inotifywait[2342]: wrtscope-audit MODIFY a b", None),
            ("inotifywait[2342]: wrtscope-audit MODIFY ", None),
            ("inotifywait[2342]: MODIFY system", None),
            ("other: wrtscope-audit MODIFY system", None),
            // Known kinds in an unknown form are never "no login" or "no roam".
            (
                "hostapd: phy1-ap0: AP-STA-CONNECTED nobody",
                Some(Event::Unreadable),
            ),
            (
                "hostapd: a b: AP-STA-CONNECTED 02:00:00:00:00:01",
                Some(Event::Unreadable),
            ),
            (
                "dropbear[1]: Pubkey auth succeeded",
                Some(Event::Unreadable),
            ),
            (
                "dispatcher.uc: luci: accepted login on x",
                Some(Event::Unreadable),
            ),
            // Not events.
            (
                "hostapd: phy0-ap0: DFS-RADAR-DETECTED Ignoring since freq=5500 info is out of own range",
                None,
            ),
            ("netifd: Interface 'wan' has link connectivity", None),
            ("netifd: Interface 'wan' is now up", None),
            ("netifd: Network device 'eth0' link is down", None),
            ("dropbear[1]: Child connection from 192.0.2.7:1", None),
            (
                "dropbear[1]: Bad password attempt for 'root' from 192.0.2.7:1",
                None,
            ),
            (
                "dispatcher.uc: luci: failed login on / for root from 192.0.2.7",
                None,
            ),
            // A client chooses its host name, so a copied line in it is not an event.
            (
                "dnsmasq-dhcp[1]: DHCPACK(br-lan) hostapd: w0: AP-STA-CONNECTED 02:00:00:00:00:01",
                None,
            ),
            (
                "dnsmasq-dhcp[1]: x luci: accepted login on / for root from 192.0.2.7",
                None,
            ),
            ("", None),
            (": ", None),
        ] {
            assert_eq!(parse(line), event, "{line}");
        }
    }

    /// A log that covers T0 to T0 + 60 minutes, with these lines at these times.
    fn covered(name: &str, lines: &[(u64, String)]) -> DeviceLog {
        let mut all = vec![row(0, T0, "cron: start")];
        all.extend((1..).zip(lines).map(|(id, (at, l))| row(id, *at, l)));
        log(name, vec![next(None, read(all, T0 + 60 * MIN))])
    }

    fn joins(at: u64) -> (u64, String) {
        (
            at,
            format!("hostapd: w0: AP-STA-CONNECTED {PHONE} auth_alg=ft"),
        )
    }

    fn leaves(at: u64) -> (u64, String) {
        (at, format!("hostapd: w0: AP-STA-DISCONNECTED {PHONE}"))
    }

    /// From, to and time of each roam.
    type Chain = Vec<(usize, usize, u64)>;

    fn of(logs: &[DeviceLog]) -> (Vec<Chain>, usize) {
        let logs: Vec<_> = logs.iter().map(|log| log.parsed(0)).collect();
        let all = roams(&logs);
        let Some(one) = all.get(&Mac::parse(PHONE).unwrap()) else {
            return (Vec::new(), 0);
        };
        let chain = |c: &Vec<Roam>| c.iter().map(|r| (r.from, r.to, r.at_ms)).collect();
        (one.chains.iter().map(chain).collect(), one.unordered)
    }

    #[test]
    fn roams_join_the_logs_of_two_devices() {
        let logs = [
            covered(
                "a",
                &[joins(T0 + MIN), leaves(T0 + 2 * MIN), joins(T0 + 3 * MIN)],
            ),
            covered("b", &[joins(T0 + 2 * MIN), joins(T0 + 150_000)]),
        ];
        let want = vec![vec![(0, 1, T0 + 2 * MIN), (1, 0, T0 + 3 * MIN)]];
        assert_eq!(of(&logs), (want, 0));
        // One device alone has no roam.
        assert_eq!(of(&logs[..1]), (vec![], 0));
    }

    #[test]
    fn close_connections_have_no_order() {
        let at = T0 + 10 * MIN;
        let pair = |ms| [covered("a", &[joins(at)]), covered("b", &[joins(at + ms)])];
        assert_eq!(of(&pair(1999)), (vec![], 1));
        assert_eq!(of(&pair(2000)), (vec![vec![(0, 1, at + 2000)]], 0));
        // After that the place of the client is not known, so the next one is no roam.
        let logs = [
            covered("a", &[joins(at), joins(at + 5 * MIN)]),
            covered("b", &[joins(at + 1000)]),
        ];
        assert_eq!(of(&logs), (vec![], 1));
    }

    #[test]
    fn a_client_that_was_away_did_not_roam() {
        let pair = |left| {
            [
                covered("a", &[joins(T0 + MIN), leaves(T0 + left)]),
                covered("b", &[joins(T0 + 10 * MIN)]),
            ]
        };
        assert_eq!(of(&pair(9 * MIN - 1)), (vec![], 0));
        assert_eq!(of(&pair(9 * MIN)).0.len(), 1);
        // A late line from a device that the client had left before says nothing.
        let logs = [
            covered("a", &[joins(T0 + MIN)]),
            covered("b", &[leaves(T0 + 2 * MIN), joins(T0 + 10 * MIN)]),
        ];
        assert_eq!(of(&logs).0.len(), 1);
    }

    #[test]
    fn no_roam_across_a_gap() {
        let a = covered("a", &[joins(T0 + MIN)]);
        let mut b = covered("b", &[joins(T0 + 10 * MIN)]);
        assert_eq!(of(&[a.clone(), b.clone()]).0.len(), 1);
        b.batches[0].covers_from_ms = T0 + 5 * MIN;
        assert_eq!(of(&[a.clone(), b.clone()]), (vec![], 0));
        assert_eq!(of(&[b, a.clone()]), (vec![], 0));
        // The log of the first device ends before the client moves.
        let mut a = a;
        a.batches[0].read_ms = T0 + 5 * MIN;
        let b = covered("b", &[joins(T0 + 10 * MIN)]);
        assert_eq!(of(&[a, b]), (vec![], 0));
    }

    #[test]
    fn labels() {
        let window = (T0 + 10 * MIN, T0 + 25 * MIN);
        let label = |log: &DeviceLog| origin(Some(log), window.0, window.1);
        let quiet = covered("a", &[]);
        assert_eq!(label(&quiet), Origin::NoLoginSeen);
        assert_eq!(label(&quiet).to_string(), "⚠ NO LOGIN SEEN");
        assert!(NO_LOGIN_LIMITS.contains("direct ubus login"));
        assert_eq!(origin(None, window.0, window.1), Origin::CoverageUnproven);

        let at = |ms: u64| covered("a", &[(ms, LOGIN.to_string())]);
        assert_eq!(
            label(&at(T0 + 12 * MIN)).to_string(),
            "· login in window: SSH root from 192.0.2.7"
        );
        let twice = covered(
            "a",
            &[
                (T0 + 12 * MIN, LOGIN.to_string()),
                (T0 + 13 * MIN, LOGIN.to_string()),
            ],
        );
        assert!(label(&twice).to_string().ends_with("192.0.2.7 (2 times)"));
        // The clocks agree only to two seconds, so the window is that much wider.
        let edge = Origin::LoginInWindow {
            logins: vec!["SSH root from 192.0.2.7".to_string()],
        };
        assert_eq!(label(&at(window.0 - 2000)), edge);
        assert_eq!(label(&at(window.0 - 2001)), Origin::NoLoginSeen);
        assert_eq!(label(&at(window.1 + 2000)), edge);
        assert_eq!(label(&at(window.1 + 2001)), Origin::NoLoginSeen);
        // Not read past the window.
        assert_eq!(
            origin(Some(&quiet), window.0, T0 + 60 * MIN - 1999),
            Origin::CoverageUnproven
        );
        assert_eq!(
            origin(Some(&quiet), window.0, T0 + 60 * MIN - 2000),
            Origin::NoLoginSeen
        );
        // A login line that cannot be read, or that has no time, is not "no login".
        let odd = covered(
            "a",
            &[(T0 + 12 * MIN, "dropbear[1]: Pubkey auth succeeded".into())],
        );
        assert_eq!(label(&odd), Origin::CoverageUnproven);
        let mut unplaced = at(T0 + 12 * MIN);
        unplaced.batches[0].entries[1].at_ms = None;
        assert_eq!(label(&unplaced), Origin::CoverageUnproven);
    }

    #[test]
    fn no_login_is_never_claimed_across_a_gap() {
        let first = next(None, read(rows(10..20, T0), T0));
        let at = T0 + 15 * MIN;
        for later in [rows(23..30, at), rows(0..5, at), rows(0..40, at)] {
            let second = next(Some(&first), read(later, at));
            assert!(second.gap.is_some());
            let log = log("ap", vec![first.clone(), second]);
            for (from, to) in [
                (T0 - 4000, at - 2000),
                (T0, T0 + MIN),
                (T0 + MIN, at - 2000),
            ] {
                assert_eq!(origin(Some(&log), from, to), Origin::CoverageUnproven);
            }
        }
        let second = next(Some(&first), read(more(20..30, T0, at), at));
        let log = log("ap", vec![first, second]);
        assert_eq!(
            origin(Some(&log), T0 - 4000, at - 2000),
            Origin::NoLoginSeen
        );
    }

    #[test]
    fn the_store_continues_across_days_and_torn_lines() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        let mac = Mac::parse("02:00:00:00:00:aa").unwrap();
        assert_eq!(store.events(&mac, 0).unwrap(), (vec![], 0));
        let add = |range: std::ops::Range<u64>, at: u64| {
            let rows = |b: Option<&Batch>| match b {
                Some(b) => more(range, b.read_ms, at),
                None => rows(range, at),
            };
            store
                .append_events(&mac, |b| advance(b, "ap", "c", read(rows(b), at)))
                .unwrap()
        };
        assert!(add(10..20, T0 - MIN).unwrap().gap.is_none());
        let second = add(20..25, T0 + MIN).unwrap();
        assert_eq!((second.gap, second.covers_from_ms), (None, T0 - MIN));
        assert!(add(20..25, T0 + MIN).is_none());

        let (all, bad) = store.events(&mac, 0).unwrap();
        assert_eq!((all.len(), bad), (2, 0));
        assert_eq!(store.events(&mac, T0).unwrap().0.len(), 1);
        let events = dir.path().join("sites/home/events/0200000000aa");
        let file = events.join("20260101.jsonl");
        assert!(events.join("20251231.jsonl.zst").is_file() && file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&file), mode(&events)), (0o600, 0o700));
        }

        // A torn line is counted, and the next read continues the last good one.
        let mut text = std::fs::read_to_string(&file).unwrap();
        text.push_str("{\"schema\":1,\"coll");
        std::fs::write(&file, &text).unwrap();
        let third = add(25..30, T0 + 2 * MIN).unwrap();
        assert_eq!((third.gap, third.covers_from_ms), (None, T0 + MIN));
        let (all, bad) = store.events(&mac, 0).unwrap();
        assert_eq!((all.len(), bad), (3, 1));

        std::fs::write(&file, "{\"schema\":2,\"other\":true}\n").unwrap();
        let error = store.events(&mac, 0).unwrap_err().to_string();
        assert!(error.contains("schema 2"), "{error}");
        assert!(store.append_events(&mac, |_| None).is_err());
    }

    #[test]
    fn a_day_that_is_over_is_compressed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        let mac = Mac::parse("02:00:00:00:00:aa").unwrap();
        let events = dir.path().join("sites/home/events/0200000000aa");
        let names = || {
            let list = std::fs::read_dir(&events).unwrap();
            let mut names: Vec<String> = list
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let add = |range: std::ops::Range<u64>, at: u64| {
            let rows = |b: Option<&Batch>| match b {
                Some(b) => more(range, b.read_ms, at),
                None => rows(range, at),
            };
            store
                .append_events(&mac, |b| advance(b, "ap", "c", read(rows(b), at)))
                .unwrap()
        };
        add(10..20, T0 - 2 * MIN);
        add(20..25, T0 - MIN);
        let plain = events.join("20251231.jsonl");
        let packed = events.join("20251231.jsonl.zst");
        let text = std::fs::read(&plain).unwrap();
        let before = store.events(&mac, 0).unwrap();
        assert_eq!(names(), ["20251231.jsonl"]);

        let third = add(25..30, T0 + MIN).unwrap();
        assert_eq!((third.gap, third.covers_from_ms), (None, T0 - MIN));
        assert_eq!(names(), ["20251231.jsonl.zst", "20260101.jsonl"]);
        assert_eq!(
            zstd::decode_all(std::fs::File::open(&packed).unwrap()).unwrap(),
            text
        );
        let (all, bad) = store.events(&mac, 0).unwrap();
        assert_eq!((&all[..2], all.len(), bad), (&before.0[..], 3, 0));
        // From a time in the compressed day, and from the next one.
        assert_eq!(store.events(&mac, T0 - MIN).unwrap().0.len(), 3);
        assert_eq!(store.events(&mac, T0).unwrap().0.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&packed).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Stopped before the text was deleted: it counts one time, and the next run ends the work.
        std::fs::write(&plain, &text).unwrap();
        assert_eq!(store.events(&mac, 0).unwrap(), (all.clone(), 0));
        assert_eq!(
            store.prunable(u64::MAX, &[]).unwrap(),
            std::slice::from_ref(&plain)
        );
        add(30..31, T0 + 2 * MIN);
        assert_eq!(names(), ["20251231.jsonl.zst", "20260101.jsonl"]);
        assert_eq!(
            store.prunable(u64::MAX, &[]).unwrap(),
            std::slice::from_ref(&packed)
        );

        // The newest batch can be in a compressed file.
        std::fs::remove_file(events.join("20260101.jsonl")).unwrap();
        let next = add(25..30, T0 + MIN).unwrap();
        assert_eq!((next.gap, next.covers_from_ms), (None, T0 - MIN));

        // A damaged file is counted, and does not give a wrong start for the next read.
        let mut bytes = std::fs::read(&packed).unwrap();
        bytes.truncate(bytes.len() - 5);
        std::fs::write(&packed, bytes).unwrap();
        assert!(store.events(&mac, 0).unwrap().1 > 0);
        std::fs::remove_file(events.join("20260101.jsonl")).unwrap();
        assert!(store.append_events(&mac, |_| None).is_err());
    }

    #[test]
    fn a_log_cut_to_a_time_shows_nothing_later() {
        let entry = |id: u64, at_ms: Option<u64>| Entry {
            id,
            time_ms: id,
            at_ms,
            priority: 30,
            msg: String::new(),
        };
        let batch = |read_ms, entries| Batch {
            schema: EVENT_SCHEMA,
            collector: "example".to_string(),
            device: "ap".to_string(),
            read_ms,
            covers_from_ms: 0,
            gap: None,
            buffer_ms: None,
            last: None,
            skipped: 0,
            unreadable: 0,
            entries,
        };
        let log = |name: &str, batches| DeviceLog {
            name: name.to_string(),
            batches,
        };
        let early = vec![entry(1, Some(99)), entry(2, None), entry(3, Some(101))];
        let logs = vec![
            log(
                "one",
                vec![batch(100, early), batch(101, vec![entry(4, Some(98))])],
            ),
            log("late", vec![batch(101, Vec::new())]),
        ];
        let cut = until(logs, 100);
        let [one] = &cut[..] else {
            panic!("{cut:?}");
        };
        let ids: Vec<u64> = one
            .batches
            .iter()
            .flat_map(|b| &b.entries)
            .map(|e| e.id)
            .collect();
        assert_eq!((one.batches.len(), ids), (1, vec![1, 2]));
    }
}
