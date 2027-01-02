//! `metrics`, `predict`, `grade`, `prune` and the attribution labels, with the real binary and
//! made-up snapshots. The clock of `predict` is real, so all times are relative to now.

#[cfg(test)]
mod t {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::action::{Channel, RadioName};
    use wrtscope::apply::{self, CHANGE_SCHEMA, Change};
    use wrtscope::events::{Batch, EVENT_SCHEMA};
    use wrtscope::ledger::{Claim, Entry, LEDGER_SCHEMA, Prediction};
    use wrtscope::metrics::{Metric, Stat};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::store::Store;
    use wrtscope::types::{Mac, Site, now_unix_millis, utc};

    const MIN: u64 = 60_000;
    const QUARTER: u64 = 15 * MIN;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    const ID: &str = "02:00:00:00:00:aa";
    const PHONE: &str = "02:00:00:00:00:01";
    const RADIO: &str = "ap-one/radio0";
    const CHANNEL: &str = "wireless.radio0.channel";
    const WIFI: &str = "wireless.@wifi-iface[radio0, lan, net.a]";

    struct Home(tempfile::TempDir);

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    impl Home {
        fn new() -> Self {
            let home = Home(tempfile::tempdir().expect("temp dir"));
            let text = format!(
                "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"ap-one\"\n\
                 url = \"https://192.0.2.1\"\nrole = \"ap\"\n",
                home.data().display()
            );
            std::fs::write(home.config(), text).expect("write config");
            std::fs::set_permissions(home.config(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            home
        }

        fn config(&self) -> PathBuf {
            self.0.path().join("config.toml")
        }

        fn data(&self) -> PathBuf {
            self.0.path().join("data")
        }

        fn site(&self) -> PathBuf {
            self.data().join("sites/home")
        }

        fn ledger(&self) -> PathBuf {
            self.site().join("ledger.jsonl")
        }

        fn store(&self) -> Store {
            Store::create(&self.data(), &Site::parse("home").expect("site")).expect("store")
        }

        fn append(&self, snapshot: &Snapshot) {
            self.store().append(snapshot).expect("append");
        }

        fn predicted(&self, prediction: Prediction) -> Entry {
            let entry = prediction.entry().expect("id");
            self.store().append_prediction(&entry).expect("append");
            entry
        }

        fn run(&self, args: &[&str]) -> Run {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.config())
                .args(args)
                .output()
                .expect("run");
            Run {
                code: output.status.code().expect("exit code"),
                out: String::from_utf8_lossy(&output.stdout).into_owned(),
                err: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }

        fn ok(&self, args: &[&str]) -> String {
            let run = self.run(args);
            assert_eq!(run.code, 0, "{}{}", run.out, run.err);
            run.out
        }

        fn json(&self, args: &[&str]) -> Value {
            serde_json::from_str(&self.run(args).out).expect("JSON")
        }

        /// Every path below the data directory.
        fn files(&self) -> BTreeSet<PathBuf> {
            fn walk(dir: &Path, out: &mut BTreeSet<PathBuf>) {
                for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                    out.insert(entry.path());
                    walk(&entry.path(), out);
                }
            }
            let mut out = BTreeSet::new();
            walk(&self.data(), &mut out);
            out
        }
    }

    fn now() -> u64 {
        now_unix_millis().expect("clock")
    }

    /// What one snapshot shows. The counters are the totals since the start.
    #[derive(Clone)]
    struct State {
        channel: &'static str,
        htmode: &'static str,
        busy_ms: u64,
    }

    fn snapshot(taken_ms: u64, start_ms: u64, state: &State) -> Snapshot {
        let age = taken_ms - start_ms;
        let responses: Map<String, Value> = [
            ("system.info", json!({"uptime": 1000 + age / 1000})),
            (
                "uci.wireless",
                json!({"values": {
                    "radio0": {".type": "wifi-device", ".anonymous": false, ".index": 0,
                        "channel": state.channel, "htmode": state.htmode},
                    "cfg1": {".type": "wifi-iface", ".anonymous": true, ".index": 1,
                        "device": "radio0", "mode": "ap", "network": "lan", "ssid": "net.a"},
                }}),
            ),
            (
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"mode": "ap"}}]}}),
            ),
            (
                "hostapd.get_status:w0",
                json!({"status": "ENABLED", "freq": 2437}),
            ),
            (
                "iwinfo.survey:w0",
                json!({"results": [{"mhz": 2437, "active_time": 1 + age,
                    "busy_time": state.busy_ms, "tx_time": 0}]}),
            ),
            (
                "iwinfo.assoclist:w0",
                json!({"results": [{"mac": PHONE, "signal": -60}]}),
            ),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_string(), body))
        .collect();
        Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms,
            devices: vec![DeviceSnapshot {
                name: "ap-one".to_string(),
                id: Some(Mac::parse(ID).expect("mac")),
                role: "ap".to_string(),
                connect_error: None,
                clock_skew_ms: None,
                planned: Vec::new(),
                records: responses
                    .keys()
                    .map(|source| FetchRecord {
                        source: source.clone(),
                        outcome: FetchOutcome::Ok,
                        sent_ms: Some(taken_ms),
                        elapsed_ms: 0,
                    })
                    .collect(),
                responses,
            }],
        }
    }

    /// A read every 15 minutes, the newest at `base`. `of` gets the number of reads before
    /// `base`, and says the channel and the busy percent of the 15 minutes before that read.
    fn record(home: &Home, base: u64, count: u64, of: impl Fn(u64) -> (&'static str, u64)) {
        let start = base - count * QUARTER;
        let mut busy_ms = 0;
        for k in (0..=count).rev() {
            let (channel, busy) = of(k);
            if k < count {
                busy_ms += QUARTER * busy / 100;
            }
            let state = State {
                channel,
                htmode: "HT20",
                busy_ms,
            };
            home.append(&snapshot(base - k * QUARTER, start, &state));
        }
    }

    /// Eight reads at 50 % busy.
    fn recorded() -> (Home, u64) {
        let home = Home::new();
        let base = now() - MIN;
        record(&home, base, 8, |_| ("36", 50));
        (home, base)
    }

    fn predict<'a>(extra: &[&'a str]) -> Vec<&'a str> {
        let mut args = vec![
            "predict",
            "--hypothesis",
            "a free channel",
            "--metric",
            "airtime.busy",
            "--subject",
            RADIO,
            "--by",
            "1h",
            "--min-samples",
            "4",
        ];
        // An option that is given again replaces the one above.
        for pair in extra.chunks(2) {
            if let Some(at) = args.iter().position(|a| a == &pair[0] && *a != "--change") {
                args.drain(at..at + 2);
            }
            args.extend_from_slice(pair);
        }
        args
    }

    #[test]
    fn metrics_table_and_filters() {
        let (home, base) = recorded();
        let out = home.ok(&["metrics"]);
        let words: Vec<Vec<&str>> = out
            .lines()
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(
            words[0],
            [
                "METRIC", "SUBJECT", "VALUES", "P10", "MEDIAN", "P90", "MEAN", "UNIT", "LAST"
            ]
        );
        let last = utc(base);
        assert!(
            words.contains(&vec![
                "airtime.busy",
                RADIO,
                "8",
                "50.0",
                "50.0",
                "50.0",
                "50.0",
                "%",
                &last
            ]),
            "{out}"
        );
        assert!(
            out.contains("client.signal") && out.contains(PHONE),
            "{out}"
        );

        let out = home.ok(&["metrics", "--device", "ap-one"]);
        assert!(out.contains(RADIO) && !out.contains(PHONE), "{out}");
        let out = home.ok(&["metrics", "--device", "ap"]);
        assert!(out.contains("no value is recorded"), "{out}");

        let value = home.json(&[
            "metrics",
            "--metric",
            "airtime.busy",
            "--since",
            "10m",
            "--json",
        ]);
        assert_eq!(value["rows"].as_array().expect("rows").len(), 1, "{value}");
        assert_eq!(value["rows"][0]["values"], 1);
        assert_eq!(value["rows"][0]["median"], 50.0);
        assert!(value["notes"].as_array().expect("notes").is_empty());

        let run = home.run(&["metrics", "--metric", "airtime"]);
        assert_eq!(run.code, 2);
        assert!(run.err.contains("airtime.not_self"), "{}", run.err);
    }

    #[test]
    fn metrics_cover_seven_days_by_default() {
        let home = Home::new();
        let base = now() - MIN;
        for (at, busy_ms) in [(9 * DAY, 0), (8 * DAY, 0), (QUARTER, 0), (0, 0)] {
            let state = State {
                channel: "36",
                htmode: "HT20",
                busy_ms,
            };
            home.append(&snapshot(base - at, base - 10 * DAY, &state));
        }
        let value = home.json(&["metrics", "--metric", "radio.clients", "--json"]);
        assert_eq!(value["rows"][0]["values"], 2, "{value}");
        let value = home.json(&[
            "metrics",
            "--metric",
            "radio.clients",
            "--since",
            "30d",
            "--json",
        ]);
        assert_eq!(value["rows"][0]["values"], 4, "{value}");
    }

    #[test]
    fn each_refusal_writes_nothing() {
        let (home, _) = recorded();
        let before = home.files();
        let change = |c: &'static str| vec!["--below", "20", "--change", c];
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (vec![], "no bound"),
            (vec!["--below", "20", "--above", "30"], "between the two"),
            (vec!["--below", "nan"], "finite"),
            (vec!["--below", "20", "--hypothesis", " "], "hypothesis"),
            (vec!["--below", "20", "--by", "31d"], "30 days"),
            (vec!["--below", "20", "--by", "0m"], "not after"),
            (vec!["--below", "20", "--by", "soon"], "--by"),
            (
                vec!["--below", "20", "--min-samples", "0"],
                "needs no value",
            ),
            (
                vec!["--below", "20", "--metric", "noise"],
                "airtime.not_self",
            ),
            (vec!["--below", "20", "--stat", "mode"], "p90"),
            (
                vec!["--below", "20", "--subject", "ap-one/radio9"],
                "subjects with values: ap-one/radio0;",
            ),
            (
                change("ap-two:wireless.radio0.channel"),
                "no device \"ap-two\"",
            ),
            (change("wireless.radio0.channel"), "DEVICE:"),
            (change("ap-one:wireless.radio1.channel"), "not an option"),
            (change("ap-one:wireless.radio0"), "not an option"),
            (change("ap-one:wireless.radio0."), "not an option"),
            (change("ap-one:wireless.radio0.channel.x"), "not an option"),
            (change("ap-one:wireless.(package).channel"), "not an option"),
            (change("ap-one:network.lan.proto"), "not an option"),
            (
                change("ap-one:wireless.@wifi-iface[radio0, lan, net.a].ssid"),
                "a part of the name of its section",
            ),
            (
                vec!["--below", "20", "--control-of", "p-000000000000"],
                "control-of",
            ),
        ];
        for (extra, why) in cases {
            let run = home.run(&predict(&extra));
            assert_eq!(run.code, 2, "{why}: {}{}", run.out, run.err);
            assert!(run.err.contains(why), "{why}: {}", run.err);
            assert_eq!(home.files(), before, "{why}");
        }
    }

    #[test]
    fn the_newest_snapshot_must_be_fresh_and_readable() {
        let home = Home::new();
        assert_eq!(home.run(&predict(&["--below", "20"])).code, 2);
        assert!(home.files().is_empty());

        record(&home, now() - 31 * MIN, 8, |_| ("36", 50));
        let run = home.run(&predict(&["--below", "20"]));
        assert_eq!(run.code, 2);
        assert!(run.err.contains("run collect"), "{}", run.err);

        let name = "29990101T000000.000Z-0000000000000000.json.zst";
        std::fs::write(home.site().join("snapshots").join(name), "not zstd").expect("write");
        let run = home.run(&predict(&["--below", "20"]));
        assert_eq!(run.code, 2);
        assert!(run.err.contains("damaged snapshot"), "{}", run.err);
        assert!(!home.ledger().exists());
    }

    #[test]
    fn dryrun_then_record_with_warnings() {
        let (home, base) = recorded();
        let before = home.files();
        let args = [
            "--below",
            "20",
            "--change",
            "ap-one:wireless.radio0.txpower",
        ];
        let mut args = predict(&args);
        let wifi = format!("ap-one:{WIFI}.hidden");
        args.extend(["--change", &wifi, "--dryrun"]);
        let run = home.run(&args);
        assert_eq!(run.code, 0, "{}", run.err);
        assert_eq!(home.files(), before);
        assert!(run.err.is_empty(), "{}", run.err);
        for line in [
            "hypothesis: a free channel",
            "metric: airtime.busy",
            "subject: ap-one/radio0",
            "expected: median below 20 %",
            "values needed: 4",
            "changes: ap-one:wireless.radio0.txpower",
            &format!("changes: {wifi}"),
            "control of: none",
            "baseline: p10 50.0, median 50.0, p90 50.0, mean 50.0 % of 8 values",
            "dry run: nothing was recorded",
        ] {
            assert!(run.out.lines().any(|l| l == line), "{line}: {}", run.out);
        }
        assert!(run.out.starts_with("id: p-"), "{}", run.out);
        assert!(run.out.contains("\ndue: "), "{}", run.out);

        let out = home.ok(&predict(&["--below", "20"]));
        assert!(out.contains("changes: none"), "{out}");
        assert!(out.contains("\nrecorded p-"), "{out}");
        let (entries, _) = home.store().ledger().expect("ledger");
        let p = &entries[0].prediction;
        assert!(entries[0].intact());
        assert_eq!(p.anchor_ms, base);
        assert_eq!(p.deadline_ms - p.recorded_ms, HOUR);
        assert_eq!((p.stat, p.min_samples), (Stat::Median, 4));

        // The MAC is kept, so that a rename does not lose the claim.
        let claimed = home.json(&predict(&[
            "--below",
            "20",
            "--change",
            "ap-one:wireless.radio0.channel",
            "--json",
        ]));
        assert_eq!(claimed["prediction"]["claims"][0]["id"], ID, "{claimed}");

        // A control of it, and the defaults.
        let id = entries[0].id.clone();
        let value = home.json(&predict(&["--below", "20", "--control-of", &id, "--json"]));
        assert_eq!(value["prediction"]["control_of"], id.as_str(), "{value}");
        assert_eq!(value["recorded"], true);
        let out = home.ok(&[
            "predict",
            "--hypothesis",
            "h",
            "--metric",
            "radio.clients",
            "--subject",
            RADIO,
            "--above",
            "5",
            "--by",
            "1d",
            "--dryrun",
        ]);
        assert!(out.contains("expected: median above 5 clients"), "{out}");
        assert!(out.contains("values needed: 8"), "{out}");

        // The bound holds now, and a short window has too few values.
        let run = home.run(&predict(&["--below", "80"]));
        assert_eq!(run.code, 0, "{}", run.err);
        assert!(run.err.contains("already holds"), "{}", run.err);
        assert!(!run.err.contains("last window"), "{}", run.err);
        for (bound, holds) in [("20", true), ("80", false)] {
            let run = home.run(&predict(&["--above", bound, "--dryrun", "--below", "90"]));
            assert_eq!(run.err.contains("already holds"), holds, "{}", run.err);
        }
        let run = home.run(&predict(&["--below", "20", "--by", "30m"]));
        assert_eq!(run.code, 0, "{}", run.err);
        assert!(
            run.err
                .contains("last window of this length has 2 values, 4 are needed"),
            "{}",
            run.err
        );
        assert!(!run.err.contains("already holds"), "{}", run.err);
    }

    #[test]
    fn baseline_is_seven_days_and_few_subjects_are_named() {
        let home = Home::new();
        let base = now() - MIN;
        for at in [8 * DAY, 2 * DAY, QUARTER, 0] {
            let state = State {
                channel: "36",
                htmode: "HT20",
                busy_ms: 0,
            };
            let mut s = snapshot(base - at, base - 10 * DAY, &state);
            let rows: Vec<Value> = (10..22)
                .map(|n| json!({"mac": format!("02:00:00:00:00:{n}"), "signal": -60}))
                .collect();
            s.devices[0].responses["iwinfo.assoclist:w0"] = json!({"results": rows});
            home.append(&s);
        }
        let asked = predict(&[
            "--metric",
            "client.signal",
            "--subject",
            "02:00:00:00:00:10",
            "--above",
            "-70",
            "--dryrun",
            "x",
        ]);
        let asked = &asked[..asked.len() - 1];
        let out = home.ok(asked);
        assert!(out.contains("of 3 values"), "{out}");

        let run = home.run(&predict(&[
            "--metric",
            "client.signal",
            "--subject",
            PHONE,
            "--above",
            "-70",
        ]));
        assert_eq!(run.code, 2);
        assert!(
            run.err.contains("02:00:00:00:00:19") && !run.err.contains("02:00:00:00:00:20"),
            "{}",
            run.err
        );
    }

    #[test]
    fn each_prediction_has_its_own_time_and_the_newest_readable_read_is_now() {
        let (home, base) = graded(10, "149");
        // Due before the change of the load: 50 % in its time.
        let mut early = prediction(base);
        early.recorded_ms -= 20 * HOUR;
        early.anchor_ms -= 20 * HOUR;
        early.deadline_ms -= 20 * HOUR;
        home.predicted(early);
        home.predicted(prediction(base));
        let mut late = prediction(base);
        late.deadline_ms = base + 1;
        let late = home.predicted(late);
        let name = "29990101T000000.000Z-0000000000000000.json.zst";
        std::fs::write(home.site().join("snapshots").join(name), "not zstd").expect("write");
        let run = home.run(&["grade"]);
        assert!(run.out.contains("median 50.0 % of 8 values"), "{}", run.out);
        assert!(run.out.contains("median 10.0 % of 8 values"), "{}", run.out);
        assert!(
            run.out.contains(&format!("PENDING {}", late.id)),
            "{}",
            run.out
        );
        assert!(
            run.out.contains("is damaged and was not read"),
            "{}",
            run.out
        );
        assert!(run.err.contains("damaged snapshot"), "{}", run.err);
    }

    #[test]
    fn negative_bounds() {
        let (home, _) = recorded();
        let out = home.ok(&predict(&[
            "--metric",
            "client.signal",
            "--subject",
            PHONE,
            "--above",
            "-70",
            "--below",
            "-50",
            "--stat",
            "p10",
        ]));
        assert!(
            out.contains("expected: p10 between -70 and -50 dBm"),
            "{out}"
        );
    }

    /// Reads for 30 hours. Before `base - 3h` 50 % busy, after it `after`. The channel is "36",
    /// and `moved` from two reads after that time.
    fn graded(after: u64, moved: &'static str) -> (Home, u64) {
        let home = Home::new();
        let base = now() - MIN;
        record(&home, base, 120, move |k| {
            let channel = if k <= 10 { moved } else { "36" };
            (channel, if k < 12 { after } else { 50 })
        });
        (home, base)
    }

    /// Recorded 3 hours before `base`, due 2 hours later.
    fn prediction(base: u64) -> Prediction {
        Prediction {
            schema: LEDGER_SCHEMA,
            collector: "c".to_string(),
            recorded_ms: base - 3 * HOUR,
            anchor_ms: base - 3 * HOUR,
            deadline_ms: base - HOUR,
            hypothesis: "a free channel".to_string(),
            metric: Metric::AirtimeBusy,
            subject: RADIO.to_string(),
            stat: Stat::Median,
            above: None,
            below: Some(20.0),
            min_samples: 8,
            moving: Default::default(),
            claims: vec![Claim {
                device: "ap-one".to_string(),
                id: Some(Mac::parse(ID).expect("mac")),
                address: CHANNEL.to_string(),
            }],
            control_of: None,
            baseline: None,
        }
    }

    #[test]
    fn confirmed_with_a_seen_change() {
        let (home, base) = graded(10, "149");
        let entry = home.predicted(prediction(base));
        let out = home.ok(&["grade"]);
        let change = format!(
            "  change ap-one:{CHANNEL} was seen between {} and {}\n",
            utc(base - 11 * QUARTER),
            utc(base - 10 * QUARTER)
        );
        let want = format!(
            "CONFIRMED {} a free channel\n  median 10.0 % of 8 values, predicted below 20 %\n  \
             same hours before: median 50.0 %\n{change}  due {}\n\
             1 confirmed, 0 refuted, 0 INDET, 0 pending\n",
            entry.id,
            utc(base - HOUR)
        );
        assert_eq!(out, want);
    }

    #[test]
    fn a_change_that_is_gone_is_named() {
        let (home, base) = graded(10, "149");
        let main = home.predicted(prediction(base));
        let mut control = prediction(base);
        control.control_of = Some(main.id.clone());
        home.predicted(control);
        let mut change = Change {
            schema: CHANGE_SCHEMA,
            id: "c-1@1".to_string(),
            at_ms: base,
            state: apply::State::Kept,
            why: String::new(),
            device: "ap-one".to_string(),
            mac: Mac::parse(ID).expect("mac"),
            radio: RadioName::parse("radio0").expect("name"),
            from: Channel::Fixed(36).into(),
            to: Channel::Fixed(149).into(),
            approved: String::new(),
            evidence: Vec::new(),
            prediction: Some(main.id),
            undoes: None,
            timer_s: None,
        };
        let text = "the change is ROLLED BACK (c-1@1), so the result says nothing about it";
        for (state, count) in [(apply::State::Kept, 0), (apply::State::RolledBack, 2)] {
            change.state = state;
            let added = home.store().append_change(&change, |_, _| None);
            added.expect("store").expect("added");
            let out = home.run(&["grade"]).out;
            assert_eq!(out.matches(text).count(), count, "{out}");
        }
    }

    #[test]
    fn refuted_indet_pending_and_one_id() {
        let (home, base) = graded(50, "36");
        let mut pending = prediction(base);
        pending.deadline_ms = base + HOUR;
        let pending = home.predicted(pending);
        let mut few = prediction(base);
        few.recorded_ms += 1;
        few.min_samples = 100;
        few.control_of = Some(pending.id.clone());
        let few = home.predicted(few);
        let mut refuted = prediction(base);
        refuted.recorded_ms -= 1;
        refuted.anchor_ms -= 1;
        let refuted = home.predicted(refuted);

        let run = home.run(&["grade"]);
        assert_eq!(run.code, 1, "{}", run.err);
        let out = run.out;
        // Oldest first, whatever the order in the file.
        let heads: Vec<&str> = out.lines().filter(|l| !l.starts_with([' ', '0'])).collect();
        assert_eq!(
            heads,
            [
                format!("REFUTED {} a free channel", refuted.id),
                format!("PENDING {} a free channel", pending.id),
                format!("INDET {} a free channel", few.id),
            ],
            "{out}"
        );
        assert!(out.contains("was NOT seen: the experiment did not run, so the result says nothing about the idea"), "{out}");
        assert!(
            out.contains("values between the prediction and its deadline, 100 are needed"),
            "{out}"
        );
        assert!(
            out.contains("same hours before: not enough values"),
            "{out}"
        );
        assert!(
            out.contains(&format!("  control of {}\n", pending.id)),
            "{out}"
        );
        assert!(
            out.ends_with("0 confirmed, 1 refuted, 1 INDET, 1 pending\n"),
            "{out}"
        );
        // A pending prediction shows no value.
        let block = out
            .split(&format!("PENDING {} a free channel\n", pending.id))
            .nth(1)
            .and_then(|rest| rest.split("INDET").next())
            .expect("block");
        assert_eq!(
            block,
            format!(
                "  due {}\n  change ap-one:{CHANNEL} was not seen yet\n",
                utc(base + HOUR)
            )
        );

        let out = home.ok(&["grade", "--id", &pending.id]);
        assert!(
            out.ends_with("0 confirmed, 0 refuted, 0 INDET, 1 pending\n"),
            "{out}"
        );
        let value = home.json(&["grade", "--json", "--id", &pending.id]);
        let one = &value["predictions"][0];
        assert_eq!(one["id"], pending.id.as_str(), "{value}");
        assert_eq!(one["subject"], RADIO);
        assert_eq!(one["grade"]["verdict"], "pending");
        assert_eq!(one["grade"]["value"], Value::Null);
        assert_eq!(one["grade"]["same_hours_before"], Value::Null);
        assert!(value["notes"].as_array().expect("notes").is_empty());

        let run = home.run(&["grade", "--id", "p-000000000000"]);
        assert_eq!(run.code, 2);
        assert!(run.err.contains("p-000000000000"), "{}", run.err);
    }

    #[test]
    fn changed_twice_and_unknown_claims() {
        let home = Home::new();
        let base = now() - MIN;
        record(&home, base, 16, |k| {
            (if k == 10 { "149" } else { "36" }, 10)
        });
        let mut twice = prediction(base);
        twice.min_samples = 1;
        twice.claims.push(Claim {
            device: "ap-two".to_string(),
            id: None,
            address: CHANNEL.to_string(),
        });
        home.predicted(twice);
        let out = home.ok(&["grade"]);
        assert!(out.contains("(2 times)"), "{out}");
        assert!(
            out.contains("change ap-two:wireless.radio0.channel is not known: the device is not"),
            "{out}"
        );
    }

    #[test]
    fn empty_edited_and_unreadable_ledger() {
        let home = Home::new();
        assert_eq!(home.ok(&["grade"]), "no prediction is recorded\n");
        assert_eq!(home.run(&["grade", "--id", "p-1"]).code, 2);
        assert!(home.files().is_empty());

        let (home, base) = graded(10, "149");
        assert_eq!(home.ok(&["grade"]), "no prediction is recorded\n");
        home.predicted(prediction(base));
        let text = std::fs::read_to_string(home.ledger()).expect("read");
        std::fs::write(home.ledger(), format!("{text}{{\"id\":\n")).expect("write");
        let run = home.run(&["grade"]);
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            run.err.contains("1 ledger lines cannot be read"),
            "{}",
            run.err
        );
        assert!(run.out.starts_with("CONFIRMED"), "{}", run.out);

        std::fs::write(home.ledger(), text.replace("20.0", "90.0")).expect("write");
        let run = home.run(&["grade"]);
        assert_eq!(run.code, 1, "{}", run.err);
        assert!(run.out.starts_with("INDET p-"), "{}", run.out);
        assert!(run.out.contains("was edited"), "{}", run.out);

        // A newer schema is not an edit.
        std::fs::remove_file(home.ledger()).expect("remove");
        let mut newer = prediction(base);
        newer.schema = LEDGER_SCHEMA + 1;
        let mut newer = newer.entry().expect("id");
        newer.id = "p-ffffffffffff".to_string();
        home.store().append_prediction(&newer).expect("append");
        let out = home.ok(&["grade"]);
        assert!(out.contains("a newer wrtscope"), "{out}");
    }

    #[test]
    fn hostile_text_is_escaped() {
        let (home, base) = graded(10, "149");
        let hostile = "a\u{1b}[31mb";
        let out = home.ok(&predict(&["--below", "20", "--hypothesis", hostile]));
        assert!(
            !out.contains('\u{1b}') && out.contains("a\\u{1b}[31mb"),
            "{out}"
        );
        let mut p = prediction(base);
        p.hypothesis = hostile.to_string();
        home.predicted(p);
        for args in [&["grade"][..], &["grade", "--json"]] {
            let out = home.run(args).out;
            assert!(
                !out.contains('\u{1b}') && out.contains("u{1b}[31mb"),
                "{out}"
            );
        }
    }

    #[test]
    fn a_time_that_is_read_in_part_is_not_settled() {
        let (home, base) = graded(10, "149");
        let mut one = prediction(base);
        one.min_samples = 4;
        home.predicted(one);
        // Unreadable files inside the time of the prediction. They count towards the limit.
        let dir = home.site().join("snapshots");
        let stamp: String = utc(base - 2 * HOUR)
            .chars()
            .filter(|c| !"-:Z".contains(*c))
            .collect();
        let fill = |numbers: std::ops::Range<u32>| {
            for n in numbers {
                let name = format!("{stamp}.{:03}Z-{n:016x}.json.zst", n % 1000);
                std::fs::write(dir.join(name), "not zstd").expect("write");
            }
        };
        // The prediction is read in full, and the day before it is not.
        fill(0..5980);
        let out = home.ok(&["grade"]);
        assert!(out.starts_with("CONFIRMED "), "{out}");
        assert!(out.contains("same hours before: not enough values"));
        assert!(out.contains("was seen between"));
        assert!(out.contains("only the newest 6000 snapshots of its time are read"));
        assert!(out.contains("is damaged and was not read"));
        fill(5980..5995);
        let out = home.ok(&["grade"]);
        assert!(
            out.starts_with("INDET ") && out.contains("too many snapshots"),
            "{out}"
        );
        assert!(out.contains("is not known: some snapshots"), "{out}");
    }

    #[test]
    fn diff_and_history_name_the_prediction() {
        let home = Home::new();
        let base = now() - MIN;
        let start = base - HOUR;
        for (at, channel, htmode) in [
            (2 * QUARTER, "36", "HT20"),
            (QUARTER, "36", "HT20"),
            (0, "149", "HT40"),
        ] {
            let state = State {
                channel,
                htmode,
                busy_ms: 0,
            };
            home.append(&snapshot(base - at, start, &state));
        }
        let mut p = prediction(base);
        // The MAC counts, not the name.
        p.claims[0].device = "old-name".to_string();
        p.recorded_ms = base - QUARTER;
        p.anchor_ms = base - QUARTER;
        p.deadline_ms = base + HOUR;
        let entry = home.predicted(p);
        let label = format!("✓ ATTRIBUTED {}", entry.id);
        for command in ["diff", "history"] {
            let run = home.run(&[command]);
            assert_eq!(run.code, 1, "{}", run.err);
            let lines: Vec<&str> = run.out.lines().map(str::trim).collect();
            let at = lines.iter().position(|l| *l == label).expect("label");
            assert!(
                lines[at - 1].starts_with("~ wireless.radio0.channel"),
                "{}",
                run.out
            );
            assert!(!lines[at - 2].starts_with('~'), "{}", run.out);
            assert_eq!(run.out.matches("ATTRIBUTED").count(), 1, "{}", run.out);
            assert!(run.out.contains("htmode"), "{}", run.out);
            assert!(run.out.contains("coverage unproven"), "{}", run.out);
            assert!(run.err.is_empty(), "{}", run.err);
        }
        let value = home.json(&["diff", "--json"]);
        assert_eq!(
            value["changes"][0]["origin"]["id"],
            entry.id.as_str(),
            "{value}"
        );

        let text = std::fs::read_to_string(home.ledger()).expect("read");
        std::fs::write(home.ledger(), format!("{text}{{\n")).expect("write");
        for command in ["diff", "history"] {
            let run = home.run(&[command]);
            assert_eq!(run.err.matches("ledger lines cannot be read").count(), 1);
            assert!(run.out.contains(&label), "{}", run.out);
        }
    }

    fn batch(read_ms: u64) -> Batch {
        Batch {
            schema: EVENT_SCHEMA,
            collector: "c".to_string(),
            device: "ap-one".to_string(),
            read_ms,
            covers_from_ms: read_ms,
            gap: None,
            buffer_ms: None,
            last: None,
            skipped: 0,
            unreadable: 0,
            entries: Vec::new(),
        }
    }

    /// Snapshots 30, 20, 9 and 1 days old and now, and log files 30, 20 and 0 days old.
    fn aged() -> (Home, u64) {
        let home = Home::new();
        let base = now() - MIN;
        let state = State {
            channel: "36",
            htmode: "HT20",
            busy_ms: 0,
        };
        for days in [30, 20, 9, 1, 0] {
            home.append(&snapshot(base - days * DAY, base - 40 * DAY, &state));
        }
        for days in [30, 20, 0] {
            home.store()
                .append_events(&Mac::parse(ID).expect("mac"), |_| {
                    Some(batch(base - days * DAY))
                })
                .expect("append");
        }
        (home, base)
    }

    fn day(ms: u64) -> String {
        utc(ms)[..10].to_string()
    }

    #[test]
    fn prune_lists_and_then_deletes() {
        let (home, base) = aged();
        assert_eq!(home.run(&["prune", "--keep", "6d"]).code, 2);
        assert_eq!(home.run(&["prune", "--keep", "soon"]).code, 2);
        assert_eq!(home.run(&["prune"]).code, 2);
        let before = home.files();
        let out = home.ok(&["prune", "--keep", "7d"]);
        assert_eq!(home.files(), before);
        assert!(
            out.starts_with("would delete (nothing is deleted without --apply)"),
            "{out}"
        );
        let snapshots = format!(
            " bytes, from {} to {}",
            utc(base - 30 * DAY),
            utc(base - 9 * DAY)
        );
        assert!(out.contains("snapshots: 3 files, "), "{out}");
        assert!(out.contains(&snapshots), "{out}");
        assert!(out.contains("log files: 2 files, "), "{out}");
        assert!(
            out.contains(&format!(
                "from {} to {}",
                day(base - 30 * DAY),
                day(base - 20 * DAY)
            )),
            "{out}"
        );
        let last = "diff and history cannot show changes from the deleted time any more\n";
        assert!(out.ends_with(last), "{out}");
        let value = home.json(&["prune", "--keep", "10d", "--json"]);
        assert_eq!(value["snapshots"]["files"], 2, "{value}");
        assert!(value["snapshots"]["bytes"].as_u64().is_some_and(|b| b > 0));
        assert_eq!(value["deleted"], false);

        let out = home.ok(&["prune", "--keep", "7d", "--apply"]);
        assert!(out.starts_with("deleted, data before "), "{out}");
        assert!(out.ends_with(last), "{out}");
        assert_eq!(home.store().list().expect("list").len(), 2);
        assert_eq!(before.len() - home.files().len(), 5);
    }

    #[test]
    fn prune_keeps_what_a_prediction_needs() {
        let (home, base) = aged();
        let mut p = prediction(base - 20 * DAY + 2 * HOUR);
        p.anchor_ms = p.recorded_ms;
        let entry = home.predicted(p);
        let out = home.ok(&["prune", "--keep", "7d", "--apply"]);
        let kept = format!("kept for {}: from ", entry.id);
        assert!(out.contains(&kept), "{out}");
        assert!(out.contains("snapshots: 2 files"), "{out}");
        assert!(out.contains("log files: 1 files"), "{out}");
        let left: Vec<u64> = home
            .store()
            .list()
            .expect("list")
            .iter()
            .map(|r| r.taken_ms)
            .collect();
        assert_eq!(left, [base - 20 * DAY, base - DAY, base]);

        let text = std::fs::read_to_string(home.ledger()).expect("read");
        std::fs::write(home.ledger(), format!("{text}{{\n")).expect("write");
        let before = home.files();
        let run = home.run(&["prune", "--keep", "7d", "--apply"]);
        assert_eq!(run.code, 2, "{}", run.out);
        assert!(run.err.contains("ledger cannot be read"), "{}", run.err);
        assert_eq!(home.files(), before);
    }

    /// Two access points for 8 hours. A phone is on ap-one and visits ap-two for 30 s in each
    /// hour, and a second client stays.
    fn roaming() -> (Home, u64) {
        let home = Home::new();
        let base = now() - MIN;
        let state = State {
            channel: "36",
            htmode: "HT20",
            busy_ms: 0,
        };
        for k in (0..=32).rev() {
            let mut one = snapshot(base - k * QUARTER, base - 9 * HOUR, &state);
            one.devices[0].responses["iwinfo.assoclist:w0"] = json!({"results": [
                {"mac": PHONE, "signal": -60}, {"mac": "02:00:00:00:00:02", "signal": -50}]});
            let mut two = one.devices[0].clone();
            two.name = "ap-two".to_string();
            two.id = Some(Mac::parse("02:00:00:00:00:bb").expect("mac"));
            two.responses["iwinfo.assoclist:w0"] = json!({"results": []});
            one.devices.push(two);
            home.append(&one);
        }
        let first = base - 8 * HOUR;
        for (name, id, after) in [
            ("ap-one", ID, [0, 330_000]),
            ("ap-two", "02:00:00:00:00:bb", [300_000, 0]),
        ] {
            let mut log = batch(base);
            log.device = name.to_string();
            log.covers_from_ms = first;
            let hours = (first / HOUR + 1)..(base / HOUR);
            let times =
                hours.flat_map(|h| after.iter().filter(|a| **a > 0).map(move |a| h * HOUR + a));
            let start = (name == "ap-one").then_some(first);
            log.entries = start
                .into_iter()
                .chain(times)
                .zip(1..)
                .map(|(at, id)| wrtscope::events::Entry {
                    id,
                    time_ms: at,
                    at_ms: Some(at),
                    priority: 30,
                    msg: format!("hostapd: w0: AP-STA-CONNECTED {PHONE} auth_alg=open"),
                })
                .collect();
            home.store()
                .append_events(&Mac::parse(id).expect("mac"), |_| Some(log))
                .expect("append");
        }
        (home, base)
    }

    /// `check` judges the newest 100 snapshots, and the logs of 7 days.
    #[test]
    fn check_finds_movement_as_far_back_as_the_logs() {
        let (home, base) = roaming();
        let text = std::fs::read_to_string(home.config()).expect("read");
        let text = format!("{text}\n[thresholds]\nroam_ping_pong_count = 2\n");
        std::fs::write(home.config(), text).expect("write");
        let state = State {
            channel: "36",
            htmode: "HT20",
            busy_ms: 0,
        };
        let add = |at: u64, signature: Option<&str>, signal: i64| {
            let mut one = snapshot(at, at - HOUR, &state);
            let replies = &mut one.devices[0].responses;
            replies["iwinfo.assoclist:w0"] = json!({"results": [
                {"mac": "02:00:00:00:00:02", "signal": -50},
                {"mac": PHONE.to_uppercase(), "signal": -60, "signal_avg": signal}]});
            let body = json!({"clients": {PHONE: {"signature": signature, "aid": 1}}});
            let source = "hostapd.get_clients:w0".to_string();
            replies.insert(source.clone(), body);
            one.devices[0].records.push(FetchRecord {
                source,
                outcome: FetchOutcome::Ok,
                sent_ms: Some(at),
                elapsed_ms: 0,
            });
            home.append(&one);
        };
        let moving = || {
            let report = home.json(&["check", "--json"]);
            let found = report["findings"].as_array().expect("findings");
            let warns = found
                .iter()
                .any(|f| f["rule"] == "roaming.client_ping_pong");
            let why = report["moving"][PHONE].as_str().map(str::to_string);
            assert_eq!(warns, why.is_none(), "{report:#}");
            why
        };
        let watch = "wifi4|probe:0|assoc:0,221(0017f2,10),htmcs:000000ff";
        for k in 33..=110 {
            add(base - k * QUARTER, None, -60);
        }
        // Older than the logs that count.
        add(base - 7 * DAY - HOUR, Some(watch), -60);
        assert_eq!(moving(), None);
        add(base - 6 * DAY, Some(watch), -60);
        assert!(moving().expect("a watch").contains("Apple Watch"));
        let out = home.ok(&["metrics", "--metric", "device.short_visits"]);
        assert!(out.contains("Apple Watch"), "{out}");

        // A damaged snapshot of that time is named.
        let mut files: Vec<PathBuf> = std::fs::read_dir(home.site().join("snapshots"))
            .expect("list")
            .map(|f| f.expect("file").path())
            .collect();
        files.sort();
        std::fs::write(&files[1], "x").expect("write");
        assert_eq!(moving(), None);
        let out = home.run(&["check"]).out;
        assert!(out.contains("damaged"), "{out}");

        // A phone of Apple, whose signal in these older snapshots shows that it moves.
        let phone = "wifi4|probe:0|assoc:0,221(0017f2,10),htmcs:0000ffff,vhtcap:0f817076";
        for k in 0..60 {
            let signal = if k % 2 == 0 { -45 } else { -75 };
            add(base - 5 * DAY + k * QUARTER, Some(phone), signal);
        }
        let why = moving().expect("it moves");
        assert!(
            why.contains("Apple device") && why.contains("30 dB"),
            "{why}"
        );
    }

    #[test]
    fn short_visits_are_graded_without_the_moving_clients() {
        let (home, base) = roaming();
        let mean = |subject: &str, metric: &str| {
            let value = home.json(&["metrics", "--metric", metric, "--json"]);
            let rows = value["rows"].as_array().expect("rows");
            let row = rows.iter().find(|r| r["subject"] == subject);
            row.map(|r| r["mean"].as_f64().expect("mean"))
        };
        assert_eq!(mean("ap-two", "device.short_visits"), Some(1.0));
        assert_eq!(mean("ap-one", "device.short_visits"), Some(0.0));
        assert_eq!(mean(PHONE, "client.short_visits"), Some(1.0));
        assert_eq!(mean(PHONE, "client.roams"), Some(2.0));

        let mut p = prediction(base);
        p.recorded_ms = base - 5 * HOUR;
        p.anchor_ms = p.recorded_ms;
        p.metric = Metric::DeviceShortVisits;
        p.subject = "ap-two".to_string();
        p.stat = Stat::Mean;
        p.below = Some(0.5);
        p.min_samples = 2;
        p.claims.clear();
        let all = home.predicted(p.clone());
        p.moving.insert(Mac::parse(PHONE).expect("mac"));
        let settled = home.predicted(p);
        let check = || {
            let out = home.run(&["grade", "--id", &all.id]).out;
            assert!(
                out.starts_with("REFUTED") && out.contains("mean 1.0 per hour"),
                "{out}"
            );
            let out = home.run(&["grade", "--id", &settled.id]).out;
            assert!(
                out.starts_with("CONFIRMED") && out.contains("mean 0.0 per hour"),
                "{out}"
            );
        };
        check();

        // The owner lists the phone later: new values change, and graded ones do not.
        let text = std::fs::read_to_string(home.config()).expect("read");
        std::fs::write(
            home.config(),
            format!(
                "moving_clients = [\"{PHONE}\"]\n{text}\n[thresholds]\nroam_ping_pong_count = 2\n"
            ),
        )
        .expect("write");
        check();
        assert_eq!(mean("ap-two", "device.short_visits"), Some(0.0));
        assert_eq!(mean(PHONE, "client.short_visits"), Some(1.0));
        let mut args = predict(&[
            "--above",
            "1",
            "--metric",
            "device.short_visits",
            "--subject",
            "ap-two",
        ]);
        args.extend(["--stat", "mean", "--dryrun"]);
        let out = home.ok(&args);
        assert!(
            out.contains(&format!("moving clients that do not count: {PHONE}\n")),
            "{out}"
        );
        assert!(out.contains("expected: mean above 1 per hour"), "{out}");
        let out = home.run(&["check"]).out;
        assert!(
            out.ends_with("expected to move: 1, --all names them\n"),
            "{out}"
        );
        assert!(home.json(&["check", "--json"])["moving"][PHONE].is_string());
        let out = home.run(&["check", "--all"]).out;
        let last = format!("move: 1\n  {PHONE}: moving_clients in the config has it\n");
        assert!(out.ends_with(&last), "{out}");
        let out = home.ok(&["metrics", "--metric", "device.short_visits"]);
        assert!(
            out.contains(&format!("move: {PHONE} (moving_clients")),
            "{out}"
        );

        std::fs::write(
            home.config(),
            format!("moving_clients = [\"{PHONE}\", \"phone\"]\n{text}"),
        )
        .expect("write");
        let run = home.run(&["check"]);
        assert_eq!(run.code, 2);
        assert!(
            run.err.contains("moving_clients 2: no MAC") && !run.err.contains("phone"),
            "{}",
            run.err
        );
        std::fs::write(
            home.config(),
            format!("moving_clients = [\"{PHONE}\"]\nsettled_clients = [\"{PHONE}\"]\n{text}"),
        )
        .expect("write");
        let run = home.run(&["check"]);
        assert_eq!(run.code, 2);
        assert!(
            run.err.contains("moving_clients and in settled"),
            "{}",
            run.err
        );
    }
}
