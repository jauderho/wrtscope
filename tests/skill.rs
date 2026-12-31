//! The agent skill in `skills/wrtscope`, and the commands `explain` and `skills install`.
//!
//! `references/commands.md` has transcripts: a block that starts with ```console and the line
//! `$ wrtscope ...`. The test `transcripts` runs each command on a synthetic site (two APs,
//! fixed times, no real data) and compares the output, stdout and then stderr. After a change
//! of the output, write the blocks again and review the diff:
//!
//!     UPDATE_TRANSCRIPTS=1 cargo test --test skill transcripts
//!
//! Do not add a command that uses the wall clock or a network.

#[cfg(test)]
mod t {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::check::RULES;
    use wrtscope::events::{Batch, EVENT_SCHEMA, Entry};
    use wrtscope::ledger::{Claim, LEDGER_SCHEMA, Prediction};
    use wrtscope::metrics::{Metric, Stat};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::store::{RunRecord, Store};
    use wrtscope::types::{Mac, Site};

    /// Not a part of the skill that is installed.
    const PAGE: &str = "../SKILL.md";
    const FILES: [&str; 4] = [
        "SKILL.md",
        "references/rules.md",
        "references/experiments.md",
        "references/commands.md",
    ];

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("skills/wrtscope")
    }

    fn read(name: &str) -> String {
        std::fs::read_to_string(root().join(name)).expect(name)
    }

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    /// The binary in `dir`, with no other environment than that directory.
    fn run(dir: &Path, args: &[&str]) -> Run {
        let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
            .env_clear()
            .env("HOME", dir)
            .env("WRTSCOPE_CONFIG", dir.join("config.toml"))
            .current_dir(dir)
            .args(args)
            .output()
            .expect("run");
        Run {
            code: output.status.code().expect("exit code"),
            out: String::from_utf8_lossy(&output.stdout).into_owned(),
            err: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    // --- The rules ---

    /// The ids of the `## ` headings of rules.md, with the number of lines that are not blank.
    fn sections() -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = Vec::new();
        for line in read("references/rules.md").lines() {
            if let Some(id) = line.strip_prefix("## ") {
                out.push((id.to_string(), 0));
            }
            if let Some(last) = out.last_mut()
                && !line.trim().is_empty()
            {
                last.1 += 1;
            }
        }
        out
    }

    #[test]
    fn each_rule_has_one_complete_section() {
        let sections = sections();
        let mut ids: Vec<&str> = sections.iter().map(|s| s.0.as_str()).collect();
        let mut rules = RULES.to_vec();
        ids.sort_unstable();
        rules.sort_unstable();
        assert_eq!(ids, rules);
        for (id, lines) in &sections {
            assert!((6..=18).contains(lines), "{id}: {lines} lines");
        }
        let text = read("references/rules.md");
        for part in text.split("\n## ").skip(1) {
            for label in [
                "Looks at:",
                "Info:",
                "Warn:",
                "INDET:",
                "Causes:",
                "Next:",
                "A person can:",
                "Wrong if:",
            ] {
                assert!(part.contains(&format!("\n- {label}")), "{label} in {part}");
            }
        }
    }

    #[test]
    fn each_rule_constant_is_in_the_list() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/check");
        let mut found = BTreeSet::new();
        for file in std::fs::read_dir(source).expect("src/check") {
            let text = std::fs::read_to_string(file.expect("entry").path()).expect("source");
            for line in text.lines() {
                let value = line
                    .split_once("const ")
                    .and_then(|(_, rest)| rest.split_once(": &str = \""))
                    .and_then(|(_, rest)| rest.split_once('"'))
                    .map(|(value, _)| value);
                if let Some(value) = value
                    && !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b"0123456789_.".contains(&b))
                {
                    found.insert(value.to_string());
                }
            }
        }
        let rules: BTreeSet<String> = RULES.iter().map(ToString::to_string).collect();
        assert_eq!(rules.len(), RULES.len(), "an id is listed twice");
        assert_eq!(found, rules);
    }

    // --- The skill files ---

    fn frontmatter(text: &str, name: &str) {
        let (front, _) = text
            .strip_prefix("---\n")
            .and_then(|s| s.split_once("\n---\n"))
            .expect("frontmatter");
        let mut fields: BTreeMap<&str, String> = BTreeMap::new();
        let mut key = "";
        for line in front.lines() {
            if let Some(more) = line.strip_prefix("  ") {
                let value = fields.get_mut(key).expect("a key before the text");
                value.push_str(more);
            } else {
                let (field, value) = line.split_once(':').expect("key: value");
                key = field;
                let value = value.trim().trim_start_matches(">-").trim();
                // A plain YAML value cannot hold this.
                assert!(!value.contains(": "), "{line}");
                assert!(fields.insert(field, value.to_string()).is_none(), "{field}");
            }
        }
        assert_eq!(fields.keys().collect::<Vec<_>>(), [&"description", &"name"]);
        assert_eq!(fields["name"], name);
        let description = fields["description"].len();
        assert!((1..=1024).contains(&description), "{description}");
    }

    #[test]
    fn frontmatter_sizes_and_links() {
        let skill = read("SKILL.md");
        frontmatter(&skill, "wrtscope");
        frontmatter(&read(PAGE), "wrtscope-quick");

        assert!(skill.lines().count() <= 200);
        assert!(read("references/experiments.md").lines().count() <= 100);
        assert!(read(PAGE).lines().count() <= 80);
        let mut links = 0;
        for name in FILES.into_iter().chain([PAGE]) {
            let here = root().join(name);
            for part in read(name).split("](").skip(1) {
                let target = part.split_once(')').expect("a closed link").0;
                let file = here.parent().expect("parent").join(target);
                assert!(file.is_file(), "{name}: {target}");
                links += 1;
            }
        }
        assert!(links >= 3, "{links}");
    }

    fn help(path: &[&str]) -> String {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut args = path.to_vec();
        args.push("--help");
        let found = run(dir.path(), &args);
        assert_eq!(found.code, 0, "{args:?}: {}", found.err);
        found.out
    }

    fn subcommands(help: &str) -> Vec<String> {
        help.lines()
            .skip_while(|l| *l != "Commands:")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_string)
            .collect()
    }

    /// Each `--flag` in `text`.
    fn flags(text: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (at, _) in text.match_indices("--") {
            let rest = &text[at + 2..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                .collect();
            if !text[..at].ends_with('-') && name.starts_with(|c: char| c != '-') {
                out.insert(format!("--{name}"));
            }
        }
        out
    }

    /// The command lines and code spans that start with `wrtscope`, and the text without the
    /// output of the transcripts.
    fn mentions(text: &str) -> (Vec<String>, String) {
        let (mut commands, mut prose, mut kept) = (Vec::new(), String::new(), String::new());
        let mut fence: Option<&str> = None;
        let mut joined = String::new();
        for line in text.lines() {
            if let Some(language) = line.strip_prefix("```") {
                fence = fence.is_none().then_some(language);
                continue;
            }
            let Some(language) = fence else {
                prose.push_str(line);
                prose.push(' ');
                kept.push_str(line);
                kept.push('\n');
                continue;
            };
            if language == "console" && !line.starts_with("$ ") {
                continue;
            }
            kept.push_str(line);
            kept.push('\n');
            let line = line.trim().trim_start_matches("$ ");
            if let Some(start) = line.strip_suffix('\\') {
                joined.push_str(start);
                continue;
            }
            joined.push_str(line);
            commands.push(std::mem::take(&mut joined));
        }
        commands.extend(prose.split('`').skip(1).step_by(2).map(str::to_string));
        commands.retain(|c| c.starts_with("wrtscope "));
        (commands, kept)
    }

    #[test]
    fn each_command_and_flag_exists() {
        let top = help(&[]);
        let names = subcommands(&top);
        let mut all = flags(&top);
        for name in &names {
            if name == "help" {
                continue;
            }
            let text = help(&[name]);
            for sub in subcommands(&text).iter().filter(|s| *s != "help") {
                all.extend(flags(&help(&[name, sub])));
            }
            all.extend(flags(&text));
        }
        let mut checked = 0;
        for name in FILES.into_iter().chain([PAGE]) {
            let (commands, text) = mentions(&read(name));
            for flag in flags(&text) {
                assert!(all.contains(&flag), "{name}: {flag}");
            }
            for command in commands {
                let mut words = command.split_whitespace().skip(1).peekable();
                let Some(first) = words.next_if(|w| !w.starts_with(['-', '<'])) else {
                    continue;
                };
                assert!(names.iter().any(|n| n == first), "{name}: {command}");
                let mut path = vec![first];
                let below = subcommands(&help(&path));
                if !below.is_empty()
                    && let Some(second) = words.next_if(|w| !w.starts_with(['-', '<']))
                {
                    assert!(below.iter().any(|n| n == second), "{name}: {command}");
                    path.push(second);
                }
                let known = flags(&help(&path));
                for flag in flags(&command) {
                    assert!(known.contains(&flag), "{name}: {command}: {flag}");
                }
                checked += 1;
            }
        }
        assert!(checked > 50, "{checked}");
    }

    // --- The synthetic site ---

    /// 2026-01-01T00:00:00Z.
    const T0: u64 = 1_767_225_600_000;
    const MIN: u64 = 60_000;
    const HOUR: u64 = 60 * MIN;
    /// Snapshots, one each 15 minutes: three settled hours.
    const READS: u64 = 13;
    const ONE: &str = "02:00:00:00:00:01";
    const TWO: &str = "02:00:00:00:00:02";
    const PHONE: &str = "02:00:00:00:00:09";
    const TABLET: &str = "02:00:00:00:00:0a";
    const IFNAME: &str = "phy0-ap0";

    fn put(d: &mut DeviceSnapshot, source: &str, body: Value) {
        match d.records.iter_mut().find(|r| r.source == source) {
            Some(record) => record.outcome = FetchOutcome::Ok,
            None => d.records.push(FetchRecord {
                source: source.to_string(),
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            }),
        }
        d.responses.insert(source.to_string(), body);
    }

    /// Read `n` of one AP. `two` is the second AP.
    fn device(two: bool, n: u64) -> DeviceSnapshot {
        let (name, id, client, signal) = if two {
            ("ap-two", TWO, TABLET, -76)
        } else {
            ("ap-one", ONE, PHONE, -55)
        };
        let mut d = DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse(id).expect("mac")),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: Some(0),
            planned: registry::device_plan().iter().map(Source::name).collect(),
            records: registry::device_plan()
                .iter()
                .map(|s| FetchRecord {
                    source: s.name(),
                    outcome: FetchOutcome::Absent,
                    sent_ms: None,
                    elapsed_ms: 0,
                })
                .collect(),
            responses: Map::new(),
        };
        let channel = if two { "auto" } else { "36" };
        // One change of each AP: the name of the second, and the power of the first.
        let power = if !two && n + 1 == READS { 17 } else { 20 };
        let host = if two && n >= 4 { "hall" } else { name };
        let section = |kind: &str, index: u64, mut options: Value| {
            options[".type"] = json!(kind);
            options[".anonymous"] = json!(false);
            options[".index"] = json!(index);
            options
        };
        put(
            &mut d,
            "uci.wireless",
            json!({"values": {
                "radio0": section("wifi-device", 0, json!({"band": "5g", "channel": channel,
                    "htmode": "HE80", "country": "DE", "txpower": power.to_string()})),
                "main": section("wifi-iface", 1, json!({"device": "radio0", "mode": "ap",
                    "ssid": "example", "encryption": "sae"})),
            }}),
        );
        put(
            &mut d,
            "uci.system",
            json!({"values": {"main": section("system", 0, json!({"hostname": host}))}}),
        );
        put(
            &mut d,
            "uci.configs",
            json!({"configs": ["dropbear", "system", "wireless"]}),
        );
        put(&mut d, "system.info", json!({"uptime": 90_000 + n * 900}));
        let revision = if two { "r2" } else { "r1" };
        put(
            &mut d,
            "system.board",
            json!({"board_name": "example,ap",
                "release": {"version": "25.12.7", "revision": revision}}),
        );
        put(
            &mut d,
            "network.wireless.status",
            json!({"radio0": {"up": true, "disabled": false, "interfaces": [{
                "section": "main", "ifname": IFNAME,
                "config": {"mode": "ap", "ssid": "example", "encryption": "sae"}}]}}),
        );
        put(
            &mut d,
            &format!("hostapd.get_status:{IFNAME}"),
            json!({"status": "ENABLED", "channel": 36, "freq": 5180}),
        );
        put(
            &mut d,
            &format!("iwinfo.info:{IFNAME}"),
            json!({"channel": 36, "frequency": 5180, "center_chan1": 42, "htmode": "HE80",
                "txpower": power}),
        );
        put(
            &mut d,
            &format!("iwinfo.txpowerlist:{IFNAME}"),
            json!({"results": [{"dbm": 23, "mw": 200}]}),
        );
        put(
            &mut d,
            &format!("iwinfo.assoclist:{IFNAME}"),
            json!({"results": [{"mac": client, "signal": signal, "signal_avg": signal,
                "noise": -95, "inactive": 100, "connected_time": 3600 + n * 900,
                "rx": {"rate": 144_000},
                "tx": {"rate": 216_000, "packets": n * 5000, "retries": n * 300,
                    "failed": n * 4}}]}),
        );
        put(
            &mut d,
            &format!("iwinfo.survey:{IFNAME}"),
            json!({"results": [{"mhz": 5180, "noise": 161, "active_time": n * 900_000,
                "busy_time": n * 450_000, "rx_time": n * 400_000, "tx_time": n * 45_000}]}),
        );
        put(
            &mut d,
            &format!("hostapd.get_clients:{IFNAME}"),
            json!({"clients": {client: {"airtime": {"rx": n * 9_000_000},
                "packets": {"rx": n * 4000}}}}),
        );
        let speed = if two { "100F" } else { "1000F" };
        let modes = json!(["100baseT-F", "1000baseT-F"]);
        put(
            &mut d,
            "network.device.status",
            json!({"lan1": {"carrier": true, "speed": speed, "link-supported": modes,
                "link-advertising": modes, "link-partner-advertising": modes,
                "statistics": {"rx_errors": 0, "tx_errors": 0}}}),
        );
        put(
            &mut d,
            "file:/proc/stat",
            json!({"data": format!("cpu  {} 0 0 {} 0 0 0 0\n", n * 900, n * 8100)}),
        );
        put(
            &mut d,
            "file:/sys/class/thermal/thermal_zone0/temp",
            json!({"data": "52000\n"}),
        );
        put(
            &mut d,
            "file:/sys/class/thermal/thermal_zone0/type",
            json!({"data": "cpu-thermal\n"}),
        );
        d
    }

    fn log(entries: &[(u64, String)]) -> Batch {
        let end = T0 + (READS - 1) * 15 * MIN;
        Batch {
            schema: EVENT_SCHEMA,
            collector: "example".to_string(),
            device: "ap".to_string(),
            read_ms: end,
            covers_from_ms: T0 - 24 * HOUR,
            gap: None,
            buffer_ms: Some(30 * MIN),
            last: None,
            skipped: 0,
            unreadable: 0,
            entries: entries
                .iter()
                .enumerate()
                .map(|(id, (at, msg))| Entry {
                    id: id as u64 + 1,
                    time_ms: *at,
                    at_ms: Some(*at),
                    priority: 30,
                    msg: msg.clone(),
                })
                .collect(),
        }
    }

    fn site() -> tempfile::TempDir {
        let home = tempfile::tempdir().expect("temp dir");
        let config = home.path().join("config.toml");
        let mut text = "site = \"home\"\ndata_dir = \"data\"\n".to_string();
        for (name, host) in [("ap-one", 2), ("ap-two", 3)] {
            text.push_str(&format!(
                "[[device]]\nname = \"{name}\"\nurl = \"https://192.0.2.{host}\"\nrole = \"ap\"\n"
            ));
        }
        // A relative path, so that no temporary path is in the output.
        std::fs::write(&config, text).expect("write config");
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let data = home.path().join("data");
        let store = Store::create(&data, &Site::parse("home").expect("site")).expect("store");
        for n in 0..READS {
            let taken_ms = T0 + n * 15 * MIN;
            let snapshot = Snapshot {
                schema: SCHEMA,
                collector: "example".to_string(),
                site: "home".to_string(),
                taken_ms,
                devices: vec![device(false, n), device(true, n)],
            };
            store.append(&snapshot).expect("append");
            store
                .append_run(&RunRecord {
                    started_ms: Some(taken_ms),
                    collector: "example".to_string(),
                    ok: true,
                    failed_devices: Vec::new(),
                    error: None,
                })
                .expect("run line");
        }
        let connect = format!("hostapd: {IFNAME}: AP-STA-CONNECTED {PHONE}");
        let radar = format!("hostapd: {IFNAME}: DFS-RADAR-DETECTED freq=5500");
        let login = "dropbear[12]: Pubkey auth succeeded for 'root' with ssh-ed25519 key \
                     SHA256:example from 192.0.2.7:50000";
        let write = "inotifywait[1234]: wrtscope-audit MOVED_TO system";
        for (id, entries) in [
            (
                TWO,
                vec![
                    (T0 + 10 * MIN, connect.clone()),
                    (T0 + 52 * MIN, write.to_string()),
                    (T0 + HOUR, radar.clone()),
                ],
            ),
            (
                ONE,
                vec![
                    (T0 + 100 * MIN, connect),
                    (T0 + 170 * MIN, login.to_string()),
                ],
            ),
        ] {
            let batch = log(&entries);
            store
                .append_events(&Mac::parse(id).expect("mac"), |_| Some(batch.clone()))
                .expect("events");
        }
        // A prediction about the change of power, made one hour before the end.
        let prediction = Prediction {
            schema: LEDGER_SCHEMA,
            collector: "example".to_string(),
            recorded_ms: T0 + 2 * HOUR,
            anchor_ms: T0 + 2 * HOUR,
            deadline_ms: T0 + 3 * HOUR,
            hypothesis: "less power lowers the airtime of others".to_string(),
            metric: Metric::AirtimeNotSelf,
            subject: "ap-one/radio0".to_string(),
            stat: Stat::Median,
            above: None,
            below: Some(30.0),
            min_samples: 4,
            moving: Default::default(),
            claims: vec![Claim {
                device: "ap-one".to_string(),
                id: Some(Mac::parse(ONE).expect("mac")),
                address: "wireless.radio0.txpower".to_string(),
            }],
            control_of: None,
            baseline: None,
        };
        let entry = prediction.entry().expect("id");
        store.append_prediction(&entry).expect("ledger");
        home
    }

    #[test]
    fn transcripts() {
        let home = site();
        let update = std::env::var_os("UPDATE_TRANSCRIPTS").is_some();
        let text = read("references/commands.md");
        let mut written = String::new();
        let mut shown = BTreeSet::new();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            written.push_str(line);
            written.push('\n');
            if line != "```console" {
                continue;
            }
            let command = lines.next().expect("a command");
            let args: Vec<&str> = command
                .strip_prefix("$ wrtscope ")
                .expect("`$ wrtscope` on the first line")
                .split_whitespace()
                .collect();
            let expected: String = lines
                .by_ref()
                .take_while(|l| *l != "```")
                .map(|l| format!("{l}\n"))
                .collect();
            let found = run(home.path(), &args);
            let output = found.out + &found.err;
            if !update {
                assert_eq!(
                    output, expected,
                    "{command}: see the head of tests/skill.rs"
                );
            }
            written.push_str(&format!("{command}\n{output}```\n"));
            shown.insert(args[0].to_string());
        }
        if update {
            std::fs::write(root().join("references/commands.md"), written).expect("write");
        }
        // `doctor`, `apply` and `undo` use the clock and the network, and `predict` the clock.
        for name in subcommands(&help(&[])) {
            if !["help", "doctor", "predict", "apply", "undo"].contains(&name.as_str()) {
                assert!(shown.contains(&name), "no transcript of {name}");
            }
        }
    }

    // The drawing in the README has the number of the rules of each family.
    #[test]
    fn the_drawing_counts_the_rules() {
        let file = |name| {
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).expect(name)
        };
        let (svg, readme) = (file("docs/flow.svg"), file("README.md"));
        let rules = read("references/rules.md");
        let count = |families: &[&str]| {
            rules
                .lines()
                .filter_map(|l| l.strip_prefix("## ")?.split_once('.'))
                .filter(|(family, _)| families.is_empty() || families.contains(family))
                .count()
        };
        for (name, families) in [
            ("Configuration", &["governance"][..]),
            ("Airtime and load", &["capacity"]),
            ("Coverage and rates", &["coverage", "throughput"]),
            ("Roaming", &["roaming"]),
            ("Devices and links", &["ap_health", "wan"]),
        ] {
            let row = svg.lines().find(|l| l.contains(&format!(">{name}<")));
            let number = format!(">{}<", count(families));
            assert!(row.expect(name).contains(&number), "{name}: {number}");
        }
        let all = format!("{} rules", count(&[]));
        assert_eq!(svg.to_lowercase().matches(&all).count(), 3, "{all}");
        assert!(readme.contains(&all), "{all}");
    }

    // --- explain ---

    #[test]
    fn explain_one_list_and_refusals() {
        let dir = tempfile::tempdir().expect("temp dir");
        let explain = |args: &[&str]| {
            let mut all = vec!["explain"];
            all.extend(args);
            run(dir.path(), &all)
        };

        let list = explain(&[]);
        assert_eq!(list.code, 0, "{}", list.err);
        assert_eq!(list.out.lines().collect::<Vec<_>>(), RULES);

        for id in RULES {
            let found = explain(&[id]);
            assert_eq!(found.code, 0, "{id}: {}", found.err);
            assert!(found.out.starts_with(&format!("## {id}\n\n- Looks at:")));
            assert_eq!(found.out.matches("\n## ").count(), 0, "{id}");
            assert!(found.out.contains("- Wrong if:"), "{id}");
        }

        let part = explain(&["ping_pong"]);
        assert_eq!(part.code, 0, "{}", part.err);
        assert_eq!(part.out, explain(&["roaming.client_ping_pong"]).out);
        assert!(part.out.starts_with("## roaming.client_ping_pong\n"));
        assert!(part.out.ends_with("in each hour.\n"), "{}", part.out);

        let many = explain(&["retry"]);
        assert_eq!((many.code, many.out.as_str()), (2, ""));
        assert_eq!(
            many.err.lines().skip(1).collect::<Vec<_>>(),
            [
                "capacity.ap_retry_share",
                "capacity.radio_tx_retry_sustained",
                "throughput.client_tx_retry_sustained",
            ]
        );

        let none = explain(&["no\u{1b}such"]);
        assert_eq!((none.code, none.out.as_str()), (2, ""));
        assert!(none.err.contains("`wrtscope explain`"), "{}", none.err);
        assert!(!none.err.contains('\u{1b}'), "{}", none.err);
    }

    // --- skills install ---

    const TARGETS: [&str; 4] = [
        "out/wrtscope/SKILL.md",
        "out/wrtscope/references/rules.md",
        "out/wrtscope/references/experiments.md",
        "out/wrtscope/references/commands.md",
    ];

    /// `skills install out`, with the state of each file.
    fn install(dir: &Path, more: &[&str], code: i32, states: [&str; 4]) {
        let mut args = vec!["skills", "install", "out"];
        args.extend(more);
        let found = run(dir, &args);
        assert_eq!(found.code, code, "{}{}", found.out, found.err);
        let expected: Vec<String> = states
            .iter()
            .zip(TARGETS)
            .map(|(state, path)| format!("{state} {path}"))
            .collect();
        assert_eq!(found.out.lines().collect::<Vec<_>>(), expected);
    }

    fn installed(dir: &Path, index: usize) -> String {
        std::fs::read_to_string(dir.join(TARGETS[index])).expect("installed")
    }

    #[test]
    fn install_writes_keeps_and_replaces() {
        let dir = tempfile::tempdir().expect("temp dir");
        let dir = dir.path();
        install(dir, &["--dryrun"], 0, ["would write"; 4]);
        assert!(!dir.join("out").exists());

        install(dir, &[], 0, ["written"; 4]);
        for (index, name) in FILES.iter().enumerate() {
            assert_eq!(installed(dir, index), read(name), "{name}");
        }
        install(dir, &[], 0, ["unchanged"; 4]);

        std::fs::write(dir.join(TARGETS[1]), "mine").expect("write");
        std::fs::remove_file(dir.join(TARGETS[2])).expect("remove");
        let states = ["unchanged", "kept, differs", "would write", "unchanged"];
        install(dir, &["--dryrun"], 1, states);
        assert!(!dir.join(TARGETS[2]).exists());
        let states = ["unchanged", "kept, differs", "written", "unchanged"];
        install(dir, &[], 1, states);
        assert_eq!(installed(dir, 1), "mine");

        let states = ["unchanged", "would write", "unchanged", "unchanged"];
        install(dir, &["--force", "--dryrun"], 0, states);
        assert_eq!(installed(dir, 1), "mine");
        let states = ["unchanged", "written", "unchanged", "unchanged"];
        install(dir, &["--force"], 0, states);
        assert_eq!(installed(dir, 1), read(FILES[1]));
    }

    /// `out` can be a link itself, as `~/.claude/skills` often is.
    #[test]
    fn install_only_adds() {
        let dir = tempfile::tempdir().expect("temp dir");
        let dir = dir.path();
        let mine = [
            ("real/other/SKILL.md", "another skill"),
            ("real/notes.md", "a file next to the skills"),
            ("real/wrtscope/mine.md", "my file in this skill"),
            ("real/wrtscope/references/mine.md", "my reference"),
            ("real/wrtscope/SKILL.md", "my version"),
        ];
        for (name, text) in mine {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, text).expect("write");
        }
        symlink(dir.join("real"), dir.join("out")).expect("link");
        let check = |changed: usize| {
            for (name, text) in &mine[..mine.len() - changed] {
                let found = std::fs::read_to_string(dir.join(name)).expect(name);
                assert_eq!(found, *text, "{name}");
            }
            assert!(dir.join("out").is_symlink());
        };
        let states = ["kept, differs", "written", "written", "written"];
        install(dir, &[], 1, states);
        check(0);
        // `--force` replaces only the files of this skill.
        let states = ["written", "unchanged", "unchanged", "unchanged"];
        install(dir, &["--force"], 0, states);
        check(1);
        assert_eq!(installed(dir, 0), read(FILES[0]));
    }

    #[test]
    fn install_refuses_links_and_wrong_types() {
        // The place of each link, and whether it stands for a directory.
        let cases = [
            ("out/wrtscope", true),
            ("out/wrtscope/references", true),
            (TARGETS[0], false),
            (TARGETS[3], false),
        ];
        for (place, is_dir) in cases {
            for dangling in [false, true] {
                let dir = tempfile::tempdir().expect("temp dir");
                let dir = dir.path();
                let target = dir.join("elsewhere");
                if !dangling && is_dir {
                    std::fs::create_dir(&target).expect("dir");
                } else if !dangling {
                    std::fs::write(&target, "keep").expect("file");
                }
                let place = dir.join(place);
                std::fs::create_dir_all(place.parent().expect("parent")).expect("parent");
                symlink(&target, &place).expect("link");
                for more in [&[][..], &["--force"], &["--dryrun"]] {
                    let mut args = vec!["skills", "install", "out"];
                    args.extend(more);
                    let found = run(dir, &args);
                    assert_eq!(found.code, 2, "{place:?}: {}{}", found.out, found.err);
                    assert!(found.err.contains("symbolic link"), "{}", found.err);
                }
                // Nothing went through the link, and nothing else was written.
                if dangling {
                    assert!(!target.exists());
                } else if is_dir {
                    assert_eq!(std::fs::read_dir(&target).expect("read").count(), 0);
                } else {
                    assert_eq!(std::fs::read_to_string(&target).expect("read"), "keep");
                }
                if place != dir.join(TARGETS[0]) {
                    assert!(!dir.join(TARGETS[0]).is_file(), "{place:?}");
                }
            }
        }
        // A directory where a file must be.
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join(TARGETS[3])).expect("dir");
        let found = run(dir.path(), &["skills", "install", "out", "--force"]);
        assert_eq!(found.code, 2, "{}", found.out);
        assert!(!dir.path().join(TARGETS[0]).exists());
    }
}
