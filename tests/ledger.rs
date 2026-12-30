//! Predictions: what can be recorded, how they are settled, claims, metrics and pruning.

#[cfg(test)]
mod t {
    use serde_json::{Value, json};
    use wrtscope::diff::{Change, diff};
    use wrtscope::ledger::{
        Baseline, Claim, ClaimState, Entry, LEDGER_SCHEMA, Prediction, Verdict, attributed, claims,
        grade,
    };
    use wrtscope::metrics::{Metric, Point, Stat, Values, values};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::series::tracks;
    use wrtscope::store::Store;
    use wrtscope::types::{Mac, Site, utc};

    /// 2026-01-10T12:00:00Z.
    const T0: u64 = 1_768_046_400_000;
    const MIN: u64 = 60_000;
    const QUARTER: u64 = 15 * MIN;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    const SUBJECT: &str = "ap-one/radio0";
    const ADDRESS: &str = "wireless.radio0.channel";

    fn prediction() -> Prediction {
        Prediction {
            schema: LEDGER_SCHEMA,
            collector: "c".to_string(),
            recorded_ms: T0,
            anchor_ms: T0 - MIN,
            deadline_ms: T0 + 2 * HOUR,
            hypothesis: "a free channel".to_string(),
            metric: Metric::AirtimeBusy,
            subject: SUBJECT.to_string(),
            stat: Stat::Median,
            above: None,
            below: Some(20.0),
            min_samples: 4,
            moving: Default::default(),
            claims: vec![Claim {
                device: "ap-one".to_string(),
                id: Some(mac()),
                address: ADDRESS.to_string(),
            }],
            control_of: None,
            baseline: Some(Baseline {
                samples: 3,
                p10: 0.1,
                median: 1.0 / 3.0,
                p90: 1e-7,
                mean: None,
            }),
        }
    }

    fn mac() -> Mac {
        Mac::parse("02:00:00:00:00:aa").unwrap()
    }

    fn entry(change: impl Fn(&mut Prediction)) -> Entry {
        let mut p = prediction();
        change(&mut p);
        p.entry().unwrap()
    }

    /// Quarter-hour values that end at `first`, `first` + 15 minutes, and so on.
    fn points(first: u64, list: &[f64]) -> Values {
        let points = (0u64..)
            .zip(list)
            .map(|(i, value)| Point {
                from_ms: first + i * QUARTER - QUARTER,
                at_ms: first + i * QUARTER,
                value: *value,
            })
            .collect();
        [(SUBJECT.to_string(), points)].into()
    }

    #[test]
    fn only_a_prediction_that_can_fail_is_accepted() {
        type Edit = fn(&mut Prediction);
        assert_eq!(prediction().problem(), None);
        let cases: [(&str, Edit); 12] = [
            ("hypothesis", |p| p.hypothesis = "  ".to_string()),
            ("no bound", |p| p.below = None),
            ("finite", |p| p.below = Some(f64::NAN)),
            ("finite", |p| p.above = Some(f64::NEG_INFINITY)),
            ("between the two", |p| p.above = Some(20.0)),
            ("not after", |p| p.deadline_ms = T0),
            ("30 days", |p| p.deadline_ms = T0 + 30 * DAY + 1),
            ("needs no value", |p| p.min_samples = 0),
            ("in the future", |p| p.anchor_ms = T0 + 1),
            ("run collect", |p| p.anchor_ms = T0 - 30 * MIN - 1),
            ("not after", |p| p.deadline_ms = 0),
            ("30 days", |p| p.deadline_ms = u64::MAX),
        ];
        for (why, edit) in cases {
            let e = entry(edit);
            let found = e.prediction.problem().expect(why);
            assert!(found.contains(why), "{why}: {found}");
            let graded = grade(&e, &points(T0 + QUARTER, &[1.0; 8]), u64::MAX);
            assert_eq!(graded.verdict, Verdict::Indeterminate, "{why}");
        }
        for edit in [
            (|p| p.above = Some(19.9)) as Edit,
            |p| p.deadline_ms = T0 + 30 * DAY,
            |p| p.anchor_ms = T0 - 30 * MIN,
            |p| p.anchor_ms = T0,
        ] {
            assert_eq!(entry(edit).prediction.problem(), None);
        }
    }

    #[test]
    fn an_edited_line_is_found() {
        let e = entry(|_| {});
        assert!(e.id.starts_with("p-") && e.id.len() == 14, "{}", e.id);
        let line = serde_json::to_string(&e).unwrap();
        let back: Entry = serde_json::from_str(&line).unwrap();
        assert_eq!(back, e);
        assert!(back.intact());
        assert_ne!(e.id, entry(|p| p.below = Some(20.1)).id);
        let edited: Entry = serde_json::from_str(&line.replace("20.0", "90.0")).unwrap();
        assert!(!edited.intact());
        let graded = grade(&edited, &points(T0 + QUARTER, &[50.0; 8]), T0 + DAY);
        assert_eq!(graded.verdict, Verdict::Indeterminate);
        assert!(graded.detail.contains("edited"), "{}", graded.detail);
        let newer = entry(|p| p.schema = LEDGER_SCHEMA + 1);
        let graded = grade(&newer, &Values::new(), T0 + DAY);
        assert!(graded.detail.contains("newer wrtscope"));
    }

    #[test]
    fn verdicts_and_exact_bounds() {
        let end = T0 + 2 * HOUR;
        let result = |e: &Entry, list: &[f64]| grade(e, &points(T0 + QUARTER, list), end);
        let e = entry(|_| {});
        let confirmed = result(&e, &[19.9; 8]);
        assert_eq!(confirmed.verdict, Verdict::Confirmed);
        assert_eq!((confirmed.samples, confirmed.value), (8, Some(19.9)));
        assert!(
            confirmed
                .detail
                .contains("median 19.9 % of 8 values, predicted below 20 %"),
            "{}",
            confirmed.detail
        );
        // The bound itself is outside.
        assert_eq!(result(&e, &[20.0; 8]).verdict, Verdict::Refuted);
        let e = entry(|p| (p.above, p.below) = (Some(20.0), None));
        assert_eq!(result(&e, &[20.0; 8]).verdict, Verdict::Refuted);
        assert_eq!(result(&e, &[20.1; 8]).verdict, Verdict::Confirmed);

        let e = entry(|_| {});
        let few = result(&e, &[1.0; 3]);
        assert_eq!(few.verdict, Verdict::Indeterminate);
        assert!(few.detail.starts_with("3 values"), "{}", few.detail);
        assert_eq!(result(&e, &[1.0; 4]).verdict, Verdict::Confirmed);
        let none = grade(&e, &Values::new(), end);
        assert_eq!((none.verdict, none.samples), (Verdict::Indeterminate, 0));

        let early = grade(&e, &points(T0 + QUARTER, &[1.0; 8]), end - 1);
        assert_eq!(early.verdict, Verdict::Pending);
        assert!(early.detail.contains(&utc(end)));
    }

    #[test]
    fn only_time_after_the_prediction_counts() {
        let e = entry(|p| p.min_samples = 1);
        // The first interval ends after the prediction, but began before it.
        let graded = grade(&e, &points(T0 + QUARTER - 1, &[99.0]), T0 + DAY);
        assert_eq!(graded.samples, 0);
        let graded = grade(&e, &points(T0 + QUARTER, &[99.0]), T0 + DAY);
        assert_eq!(graded.samples, 1);
        let last = T0 + 2 * HOUR;
        assert_eq!(grade(&e, &points(last, &[1.0]), T0 + DAY).samples, 1);
        assert_eq!(grade(&e, &points(last + 1, &[1.0]), T0 + DAY).samples, 0);
    }

    #[test]
    fn the_same_hours_before_are_shown() {
        let e = entry(|_| {});
        let mut all = points(T0 + QUARTER - DAY, &[40.0; 8]);
        let later = points(T0 + QUARTER, &[10.0; 8]).remove(SUBJECT).unwrap();
        all.get_mut(SUBJECT).unwrap().extend(later);
        let graded = grade(&e, &all, T0 + DAY);
        assert_eq!(
            (graded.value, graded.same_hours_before),
            (Some(10.0), Some(40.0))
        );
        assert_eq!(e.prediction.needs_from_ms(), T0 - DAY);
        // A window of more than one day goes back by two.
        let long = entry(|p| p.deadline_ms = T0 + DAY + 1);
        assert_eq!(long.prediction.needs_from_ms(), T0 - 2 * DAY);
        let few = points(T0 + QUARTER - DAY, &[40.0; 3]);
        assert_eq!(grade(&e, &few, T0 + DAY).same_hours_before, None);
    }

    #[test]
    fn statistics() {
        let list = [4.0, 1.0, 3.0, 2.0, f64::NAN];
        for (stat, want) in [
            (Stat::Min, 1.0),
            (Stat::P10, 1.3),
            (Stat::Median, 2.5),
            (Stat::P90, 3.7),
            (Stat::Max, 4.0),
        ] {
            let got = stat.of(list).unwrap();
            assert!((got - want).abs() < 1e-9, "{} {got}", stat.name());
            assert_eq!(stat.of([7.0]), Some(7.0));
            assert_eq!(stat.of([]), None);
        }
    }

    fn ap(taken_ms: u64, channel: Option<&str>) -> Snapshot {
        let mut options = json!({".type": "wifi-device", ".anonymous": false, "band": "5g"});
        if let Some(channel) = channel {
            options["channel"] = json!(channel);
        }
        let body = json!({"values": {"radio0": options}});
        let record = FetchRecord {
            source: "uci.wireless".to_string(),
            outcome: FetchOutcome::Ok,
            sent_ms: Some(taken_ms + 100),
            elapsed_ms: 0,
        };
        Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "s".to_string(),
            taken_ms,
            devices: vec![DeviceSnapshot {
                name: "ap-one".to_string(),
                id: Some(mac()),
                role: "ap".to_string(),
                connect_error: None,
                clock_skew_ms: None,
                planned: Vec::new(),
                records: vec![record],
                responses: [("uci.wireless".to_string(), body)].into_iter().collect(),
            }],
        }
    }

    #[test]
    fn a_prediction_claims_its_change() {
        let change = |from, to| -> Change {
            diff(&ap(T0 - MIN, from), &ap(T0 + QUARTER, to))
                .changes
                .remove(0)
        };
        let moved = change(Some("36"), Some("149"));
        assert_eq!(moved.address(), ADDRESS);
        let all = [entry(|_| {})];
        let by = |ledger: &[Entry], id: Option<&Mac>, from, to| {
            attributed(ledger, &moved, id, from, to).map(|e| e.id.clone())
        };
        let id = mac();
        let window = (T0 - MIN, T0 + QUARTER);
        assert_eq!(
            by(&all, Some(&id), window.0, window.1),
            Some(all[0].id.clone())
        );
        // Of two attempts, the newer one made the change.
        let two = [entry(|_| {}), entry(|p| p.hypothesis = "again".to_string())];
        assert_eq!(
            by(&two, Some(&id), window.0, window.1),
            Some(two[1].id.clone())
        );
        // The option was not set before.
        assert!(
            attributed(
                &all,
                &change(None, Some("149")),
                Some(&id),
                window.0,
                window.1
            )
            .is_some()
        );
        // Read before the prediction's snapshot, or changed before the prediction.
        assert_eq!(by(&all, Some(&id), window.0 - 1, window.1), None);
        assert_eq!(by(&all, Some(&id), window.0, T0 - 1), None);
        assert_eq!(by(&all, Some(&id), window.0, T0), Some(all[0].id.clone()));
        // After the deadline.
        let end = T0 + 2 * HOUR;
        assert_eq!(by(&all, Some(&id), end, end + QUARTER), None);
        assert!(by(&all, Some(&id), end - 1, end + QUARTER).is_some());
        // Another device, another option, an edited line.
        let other = Mac::parse("02:00:00:00:00:bb").unwrap();
        assert_eq!(by(&all, Some(&other), window.0, window.1), None);
        assert!(by(&all, None, window.0, window.1).is_some());
        let wrong = [entry(|p| {
            p.claims[0].address = "wireless.radio0.htmode".to_string()
        })];
        assert_eq!(by(&wrong, Some(&id), window.0, window.1), None);
        let mut edited = all.clone();
        edited[0].prediction.hypothesis = "later".to_string();
        assert_eq!(by(&edited, Some(&id), window.0, window.1), None);
    }

    #[test]
    fn claims_are_checked_against_the_snapshots() {
        let p = prediction();
        let at = |n: u64| T0 - MIN + n * QUARTER;
        let quiet = [ap(at(0), Some("36")), ap(at(1), Some("36"))];
        assert_eq!(claims(&p, &quiet), [ClaimState::NotObserved]);
        let undone = [
            ap(at(0), Some("36")),
            ap(at(1), Some("149")),
            ap(at(2), Some("36")),
        ];
        assert_eq!(
            claims(&p, &undone),
            [ClaimState::Observed {
                from: utc(at(0)),
                to: utc(at(1)),
                times: 2
            }]
        );
        // A change before the prediction or after the deadline is not the claimed one.
        let early = [
            ap(at(0) - 1, Some("1")),
            ap(at(0), Some("36")),
            ap(at(1), Some("36")),
        ];
        assert_eq!(claims(&p, &early), [ClaimState::NotObserved]);
        let late = [
            ap(at(0), Some("36")),
            ap(at(1), Some("36")),
            ap(p.deadline_ms + 1, Some("149")),
        ];
        assert_eq!(claims(&p, &late), [ClaimState::NotObserved]);

        let unknown = |list: &[Snapshot], part: &str| {
            let [ClaimState::Unknown { why }] = &claims(&p, list)[..] else {
                panic!("{:?}", claims(&p, list));
            };
            assert!(why.contains(part), "{why}");
        };
        unknown(&quiet[..1], "fewer than two");
        let mut failed = quiet.clone();
        failed[1].devices[0].records[0].outcome = FetchOutcome::Denied;
        unknown(&failed, "refused by the ACL");
        let mut gone = quiet.clone();
        gone[1].devices.clear();
        unknown(&gone, "not in a snapshot");
        // A change during an outage is found by the next good read.
        let mut outage = undone.clone();
        outage[1].devices[0].connect_error = Some("refused".to_string());
        outage[2] = ap(at(2), Some("149"));
        assert_eq!(
            claims(&p, &outage),
            [ClaimState::Observed {
                from: utc(at(0)),
                to: utc(at(2)),
                times: 1
            }]
        );
        assert!(claims(&entry(|p| p.claims.clear()).prediction, &quiet).is_empty());
    }

    /// Two reads, 15 minutes apart, of an AP with one client.
    fn measured() -> Vec<Snapshot> {
        (0..2u64)
            .map(|n| {
                let mut snapshot = ap(T0 + n * QUARTER, Some("6"));
                let device = &mut snapshot.devices[0];
                let bodies: [(&str, Value); 9] = [
                    ("system.info", json!({"uptime": 1000 + n * 900})),
                    (
                        "network.wireless.status",
                        json!({"radio0": {"interfaces":
                        [{"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}}]}}),
                    ),
                    (
                        "hostapd.get_status:w0",
                        json!({"status": "ENABLED", "freq": 2437, "channel": 6}),
                    ),
                    (
                        "iwinfo.info:w0",
                        json!({"htmode": "HT20", "center_chan1": 6}),
                    ),
                    (
                        "iwinfo.assoclist:w0",
                        json!({"results": [{"mac": "02:00:00:00:00:01",
                        "signal": -60, "connected_time": 5000 + n * 900,
                        "tx": {"packets": n * 300, "retries": n * 100, "failed": 0}}]}),
                    ),
                    (
                        "iwinfo.survey:w0",
                        json!({"results": [{"mhz": 2437, "active_time": 1 + n * 900_000,
                        "busy_time": n * 450_000, "tx_time": n * 90_000}]}),
                    ),
                    (
                        "hostapd.get_clients:w0",
                        json!({"clients": {"02:00:00:00:00:01":
                        {"airtime": {"rx": n * 9_000_000}, "packets": {"rx": 1 + n}}}}),
                    ),
                    (
                        "file:/proc/stat",
                        json!({"data": format!("cpu  {} 0 0 {} 0 0 0 0 0 0\n",
                        n * 25, n * 75)}),
                    ),
                    (
                        "file:/sys/class/thermal/thermal_zone0/temp",
                        json!({"data": "51500\n"}),
                    ),
                ];
                for (source, body) in bodies {
                    device.records.push(FetchRecord {
                        source: source.to_string(),
                        outcome: FetchOutcome::Ok,
                        sent_ms: Some(snapshot.taken_ms),
                        elapsed_ms: 0,
                    });
                    device.responses.insert(source.to_string(), body);
                }
                snapshot
            })
            .collect()
    }

    #[test]
    fn each_metric_has_values() {
        let snapshots = measured();
        let all = tracks(&snapshots);
        let sensor = "ap-one//sys/class/thermal/thermal_zone0/temp (unknown)";
        let client = "02:00:00:00:00:01";
        for (metric, subject, count, value) in [
            (Metric::AirtimeBusy, SUBJECT, 1, 50.0),
            (Metric::AirtimeTx, SUBJECT, 1, 10.0),
            (Metric::AirtimeNotSelf, SUBJECT, 1, 39.0),
            (Metric::RadioRetry, SUBJECT, 1, 25.0),
            (Metric::RadioClients, SUBJECT, 2, 1.0),
            (Metric::ClientRetry, client, 1, 25.0),
            (Metric::ClientSignal, client, 2, -60.0),
            (Metric::Cpu, "ap-one", 1, 25.0),
            (Metric::Temperature, sensor, 2, 51.5),
        ] {
            let found = values(metric, &all);
            assert_eq!(found.keys().collect::<Vec<_>>(), [subject], "{metric:?}");
            let points = &found[subject];
            assert_eq!(points.len(), count, "{metric:?}");
            let last = points[count - 1];
            assert!((last.value - value).abs() < 1e-9, "{metric:?} {last:?}");
            assert_eq!(last.at_ms, T0 + QUARTER);
            let from = if count == 1 { T0 } else { T0 + QUARTER };
            assert_eq!(last.from_ms, from, "{metric:?}");
            assert_eq!(Metric::parse(metric.name()), Some(metric));
            assert_eq!(json!(metric), json!(metric.name()));
        }
        assert_eq!(Metric::parse("airtime"), None);
    }

    #[test]
    fn a_metric_needs_only_the_sources_that_it_names() {
        let mut full = measured();
        for snapshot in &mut full {
            let responses = &mut snapshot.devices[0].responses;
            for source in [
                "uci.dawn",
                "uci.configs",
                "dawn.get_hearing_map",
                "network.device.status",
                "iwinfo.txpowerlist:w0",
            ] {
                responses.insert(source.to_string(), json!({}));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        let references: Vec<_> = full.iter().map(|s| store.append(s).unwrap()).collect();
        let count = |s: &[Snapshot]| s[0].devices[0].responses.len();
        for metric in Metric::ALL {
            let load = |r| store.load_only(r, |source| metric.uses(source)).unwrap();
            let thin: Vec<Snapshot> = references.iter().map(load).collect();
            assert!(count(&thin) + 5 < count(&full), "{metric:?}");
            let found = values(metric.in_snapshots(), &tracks(&thin));
            assert!(!found.is_empty(), "{metric:?}");
            assert_eq!(
                found,
                values(metric.in_snapshots(), &tracks(&full)),
                "{metric:?}"
            );
        }
    }

    #[test]
    fn values_that_prove_little_are_left_out() {
        let edited = |edit: fn(&mut serde_json::Map<String, Value>)| {
            let mut snapshots = measured();
            edit(&mut snapshots[1].devices[0].responses);
            snapshots
        };
        // 99 packets are enough for a client and not for a radio, 49 for neither.
        for (packets, client, radio) in [(100, 1, 1), (99, 1, 0), (50, 1, 0), (49, 0, 0)] {
            let mut snapshots = measured();
            let body = &mut snapshots[1].devices[0].responses["iwinfo.assoclist:w0"];
            body["results"][0]["tx"]["packets"] = json!(packets);
            let all = tracks(&snapshots);
            assert_eq!(values(Metric::ClientRetry, &all).len(), client, "{packets}");
            assert_eq!(values(Metric::RadioRetry, &all).len(), radio, "{packets}");
        }
        // Without the airtime of our clients there is only an upper bound.
        let bound = edited(|r| {
            r.remove("hostapd.get_clients:w0");
        });
        assert!(values(Metric::AirtimeNotSelf, &tracks(&bound)).is_empty());
        assert_eq!(values(Metric::AirtimeBusy, &tracks(&bound)).len(), 1);
        // No list of clients is not zero clients.
        let unread = edited(|r| r["iwinfo.assoclist:w0"] = json!({}));
        assert_eq!(
            values(Metric::RadioClients, &tracks(&unread))[SUBJECT].len(),
            1
        );
        let empty = edited(|r| r["iwinfo.assoclist:w0"] = json!({"results": []}));
        let points = &values(Metric::RadioClients, &tracks(&empty))[SUBJECT];
        assert!(points[1].value.abs() < 1e-9);
    }

    #[test]
    fn the_store_keeps_the_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        assert_eq!(store.ledger().unwrap(), (vec![], 0));
        let (a, b) = (entry(|_| {}), entry(|p| p.above = Some(1.0)));
        store.append_prediction(&a).unwrap();
        let path = dir.path().join("sites/home/ledger.jsonl");
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("{\"id\":\"p-");
        std::fs::write(&path, text).unwrap();
        store.append_prediction(&b).unwrap();
        assert_eq!(store.ledger().unwrap(), (vec![a, b], 1));
    }

    #[test]
    fn prune_keeps_what_is_needed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        let days: Vec<u64> = (0..6).map(|d| T0 + d * DAY).collect();
        let paths: Vec<_> = days
            .iter()
            .map(|at| store.append(&ap(*at, None)).unwrap().path)
            .collect();
        let events = dir.path().join("sites/home/events/0200000000aa");
        std::fs::create_dir_all(&events).unwrap();
        let file = |day: &str| events.join(format!("{day}.jsonl"));
        for day in ["20260110", "20260111", "20260112"] {
            std::fs::write(file(day), "").unwrap();
        }
        std::fs::write(events.join("notes.jsonl"), "").unwrap();

        // The time of a snapshot itself is kept, and so is each day that has not ended.
        let some = store.prunable(days[2], &[]).unwrap();
        assert_eq!(
            some,
            [
                paths[0].clone(),
                paths[1].clone(),
                file("20260110"),
                file("20260111")
            ]
        );
        let midnight = T0 + 12 * HOUR;
        assert_eq!(
            store.prunable(midnight, &[]).unwrap(),
            [paths[0].clone(), file("20260110")]
        );
        assert_eq!(
            store.prunable(midnight - 1, &[]).unwrap(),
            [paths[0].clone()]
        );
        // The newest two snapshots and the newest log file stay.
        let all = store.prunable(u64::MAX, &[]).unwrap();
        assert_eq!(all.len(), 4 + 2);
        assert!(!all.contains(&paths[4]) && !all.contains(&file("20260112")));
        // A span that a prediction needs, with both ends.
        let kept = store.prunable(u64::MAX, &[(days[1], days[2])]).unwrap();
        assert_eq!(kept, [paths[0].clone(), paths[3].clone(), file("20260110")]);

        store.remove(&kept).unwrap();
        assert_eq!(store.list().unwrap().len(), 4);
        assert!(!file("20260110").exists() && file("20260111").exists());
        assert!(store.remove(&kept).is_err());
    }
}
