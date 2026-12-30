//! `wrtscope series` with the real binary and made-up snapshots.

#[cfg(test)]
mod t {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::store::Store;
    use wrtscope::types::Site;

    const QUARTER_MS: u64 = 900_000;

    struct Home(tempfile::TempDir);

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    impl Home {
        fn new() -> Self {
            let home = Home(tempfile::tempdir().expect("temp dir"));
            let config = home.0.path().join("config.toml");
            let text = format!(
                "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"ap-one\"\n\
                 url = \"https://192.0.2.1\"\nrole = \"ap\"\n",
                home.0.path().join("data").display()
            );
            std::fs::write(&config, text).expect("write config");
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            home
        }

        fn store(&self) -> Store {
            let site = Site::parse("home").expect("site");
            Store::create(&self.0.path().join("data"), &site).expect("store")
        }

        fn run(&self, args: &[&str]) -> Run {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.0.path().join("config.toml"))
                .arg("series")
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
            assert_eq!(run.code, 0, "{}", run.err);
            run.out
        }
    }

    fn device(n: u64, uptime: u64) -> DeviceSnapshot {
        let responses: Map<String, Value> = [
            ("system.info", json!({"uptime": uptime})),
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
                json!({"results": [{"mhz": 2437, "active_time": n * 900_000,
                    "busy_time": n * 450_000, "tx_time": n * 90_000}]}),
            ),
            (
                "iwinfo.assoclist:w0",
                json!({"results": [{"mac": "02:00:00:00:00:01", "connected_time": n * 900,
                    "tx": {"packets": n * 1000, "retries": n * 100, "failed": n}}]}),
            ),
            (
                "network.device.status",
                json!({"lan1": {"link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": n * 2, "tx_errors": 0, "rx_fifo_errors": 0}},
                    "lan2": {"link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": 0, "tx_errors": 0, "rx_fifo_errors": n / 3 * 7}}}),
            ),
            (
                "file:/sys/class/net/lan1/carrier_changes",
                json!({"data": "2"}),
            ),
            (
                "file:/sys/class/net/lan2/carrier_changes",
                json!({"data": "2"}),
            ),
            (
                "file:/proc/stat",
                json!({"data": format!("cpu  {} 0 0 {} 0 0 0 0", n * 30, n * 70)}),
            ),
            (
                "file:/sys/class/thermal/thermal_zone0/temp",
                json!({"data": "61500"}),
            ),
            (
                "file:/sys/class/thermal/thermal_zone0/type",
                json!({"data": "cpu\u{1b}[2J"}),
            ),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_string(), body))
        .collect();
        DeviceSnapshot {
            name: "ap-one".to_string(),
            id: None,
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: responses
                .keys()
                .map(|source| FetchRecord {
                    source: source.clone(),
                    outcome: FetchOutcome::Ok,
                    sent_ms: Some(n * QUARTER_MS),
                    elapsed_ms: 0,
                })
                .collect(),
            responses,
        }
    }

    fn snapshot(n: u64, device: DeviceSnapshot) -> Snapshot {
        Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: n * QUARTER_MS,
            devices: vec![device],
        }
    }

    /// Reads 1 to 3, then a restart before read 4.
    fn recorded() -> Home {
        let home = Home::new();
        let store = home.store();
        for n in 1..=4 {
            let uptime = if n == 4 { 60 } else { 10_000 + n * 900 };
            store
                .append(&snapshot(n, device(n, uptime)))
                .expect("append");
        }
        home
    }

    /// The words of each line, without the header.
    fn rows(out: &str) -> Vec<Vec<&str>> {
        out.lines()
            .skip(1)
            .filter(|l| !l.starts_with("note:"))
            .map(|l| l.split_whitespace().collect())
            .collect()
    }

    #[test]
    fn the_tables() {
        let home = recorded();
        let t = [
            "1970-01-01T00:30:00Z",
            "1970-01-01T00:45:00Z",
            "1970-01-01T01:00:00Z",
        ];

        let out = home.ok(&["airtime"]);
        assert!(out.starts_with("TIME"), "{out}");
        assert!(out.contains("NOT-SELF%"), "{out}");
        let got = rows(&out);
        assert_eq!(got.len(), 3, "{out}");
        assert_eq!(
            got[0],
            [
                t[0], "ap-one", "radio0", "2437", "50.0", "10.0", "-", "<=40.0"
            ]
        );
        assert_eq!(got[2], [t[2], "ap-one", "restart", "-", "-", "-", "-", "-"]);

        let out = home.ok(&["clients"]);
        assert_eq!(
            rows(&out)[1],
            [
                t[1],
                "ap-one",
                "radio0",
                "02:00:00:00:00:01",
                "1000",
                "100",
                "1"
            ]
        );

        let out = home.ok(&["cpu"]);
        assert_eq!(
            rows(&out),
            [
                [t[0], "ap-one", "30.0"],
                [t[1], "ap-one", "30.0"],
                [t[2], "ap-one", "restart"]
            ]
        );

        let out = home.ok(&["temperature"]);
        let got = rows(&out);
        // One row for each read, and one for the restart.
        assert_eq!(got.len(), 5, "{out}");
        assert_eq!(got[0].last(), Some(&"61.5"));
        assert_eq!(got[3][2], "restart");
        assert!(!out.contains('\u{1b}'), "{out:?}");

        let out = home.ok(&["ports"]);
        assert_eq!(
            rows(&out),
            [
                [t[0], "ap-one", "lan1", "2", "0", "0"],
                [t[1], "ap-one", "lan1", "2", "0", "0"],
                [t[1], "ap-one", "lan2", "0", "0", "7"],
                [t[2], "ap-one", "restart", "-", "-", "-"]
            ]
        );
        assert!(out.trim_end().ends_with("or unknown, are shown"), "{out}");
    }

    #[test]
    fn since_device_and_json() {
        let home = recorded();
        let out = home.ok(&["cpu", "--since", "20m", "--device", "ap-one"]);
        assert_eq!(rows(&out).len(), 2, "{out}");
        assert!(
            out.contains("00:45:00Z") && !out.contains("00:30:00Z"),
            "{out}"
        );

        let value: Value = serde_json::from_str(&home.ok(&["airtime", "--json"])).expect("JSON");
        assert_eq!(value["rows"][0]["busy%"], "50.0");
        assert_eq!(value["rows"][0]["own-rx%"], Value::Null);
        assert_eq!(value["rows"][2]["radio"], "restart");

        let run = home.run(&["cpu", "--device", "ap-nine"]);
        assert_eq!(run.code, 2);
        assert!(run.err.contains("ap-nine"), "{}", run.err);
        assert_eq!(home.run(&["cpu", "--since", "soon"]).code, 2);
    }

    #[test]
    fn nothing_recorded_and_one_read() {
        let home = Home::new();
        assert_eq!(home.run(&["cpu"]).code, 2);
        let store = home.store();
        assert_eq!(home.run(&["cpu"]).code, 2);
        store.append(&snapshot(1, device(1, 100))).expect("append");
        let out = home.ok(&["cpu"]);
        assert!(out.contains("two good reads are needed"), "{out}");
    }

    #[test]
    fn switch_ports_and_unread_ports_are_said() {
        let home = Home::new();
        let store = home.store();
        for n in 1..=2 {
            let mut d = device(n, 10_000 + n * 900);
            d.responses.remove("network.device.status");
            let source = "luci.getSwconfigPortState";
            d.responses
                .insert(source.into(), json!({"result": [{"port": 1}]}));
            d.records.push(FetchRecord {
                source: source.into(),
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            });
            store.append(&snapshot(n, d)).expect("append");
        }
        let out = home.ok(&["ports"]);
        assert_eq!(
            rows(&out),
            [["1970-01-01T00:30:00Z", "ap-one", "-", "-", "-", "-"]]
        );
        assert!(out.contains("switch ports are not available"), "{out}");
    }

    #[test]
    fn damaged_and_too_many_snapshots() {
        let home = recorded();
        let dir = home.0.path().join("data/sites/home/snapshots");
        // Older than all real ones, and not readable.
        for ms in 0..997 {
            let name = format!("19700101T000000.{ms:03}Z-0000000000000000.json.zst");
            std::fs::write(dir.join(name), "not zstd").expect("write");
        }
        let run = home.run(&["cpu"]);
        assert_eq!(run.code, 0, "{}", run.err);
        assert!(run.err.contains("damaged snapshot"), "{}", run.err);
        assert!(
            run.out.contains("is damaged and was not read"),
            "{}",
            run.out
        );
        assert!(
            run.out.contains("newest 1000 snapshots are read, 1 older"),
            "{}",
            run.out
        );
        assert_eq!(rows(&run.out).len(), 3);
    }
}
