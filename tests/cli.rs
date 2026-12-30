//! The real binary. Nothing here talks to anything but a closed port on localhost.

#[cfg(test)]
mod t {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    use wrtscope::store::{RunRecord, Store};
    use wrtscope::types::Site;

    const SECRET: &str = "hunter2-very-secret";
    const DEVICE: &str =
        "[[device]]\nname = \"ap-office\"\nurl = \"https://127.0.0.1:1\"\nrole = \"ap\"\n";

    struct Home(tempfile::TempDir);

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    impl Home {
        fn new() -> Self {
            Home(tempfile::tempdir().expect("temp dir"))
        }

        fn config(&self) -> PathBuf {
            self.0.path().join("config.toml")
        }

        fn data(&self) -> PathBuf {
            self.0.path().join("data")
        }

        fn write(&self, devices: &str) {
            let text = format!(
                "site = \"home\"\ndata_dir = \"{}\"\ntimeout_s = 2\n{devices}",
                self.data().display()
            );
            std::fs::write(self.config(), text).expect("write config");
            std::fs::set_permissions(self.config(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }

        fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Run {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.config())
                .envs(env.iter().copied())
                .args(args)
                .output()
                .expect("run");
            Run {
                code: output.status.code().expect("exit code"),
                out: String::from_utf8_lossy(&output.stdout).into_owned(),
                err: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }
    }

    #[test]
    fn dryrun_prints_calls_and_creates_nothing() {
        let home = Home::new();
        home.write(DEVICE);
        let run = home.run(&["collect", "--dryrun"], &[]);
        assert_eq!(run.code, 0, "{}", run.err);
        assert!(
            run.out.contains("ap-office https://127.0.0.1:1"),
            "{}",
            run.out
        );
        assert!(run.out.contains("system info"), "{}", run.out);
        assert!(run.out.contains("<ifname>"), "{}", run.out);
        assert!(!home.data().exists());
    }

    #[test]
    fn collect_flags_choose_the_parts() {
        let home = Home::new();
        home.write(DEVICE);
        for (flags, snapshot, events) in [
            (&[][..], true, true),
            (&["--snapshot"], true, false),
            (&["--events"], false, true),
        ] {
            let run = home.run(&[&["collect", "--dryrun"], flags].concat(), &[]);
            assert_eq!(run.code, 0, "{}", run.err);
            assert_eq!(run.out.contains("uci get"), snapshot, "{}", run.out);
            assert_eq!(run.out.contains("log read"), events, "{}", run.out);
        }
        let both = home.run(&["collect", "--dryrun", "--snapshot", "--events"], &[]);
        assert_eq!(both.code, 2);

        let env = [("WRTSCOPE_PASSWORD", SECRET)];
        let down = home.run(&["collect", "--events"], &env);
        assert_eq!(down.code, 2, "{}", down.err);
        assert!(down.out.contains("ap-office: log not read"), "{}", down.out);
        let store = Store::open(&home.data(), &Site::parse("home").expect("site"))
            .expect("open")
            .expect("recorded");
        let (runs, _) = store.runs().expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].failed_devices, ["ap-office"]);
    }

    #[test]
    fn neighbors_needs_a_snapshot_and_shows_the_scan() {
        let home = Home::new();
        home.write(DEVICE);
        let scan = "iwinfo scan {\"device\":\"<ifname>\"}";
        let plain = home.run(&["collect", "--dryrun"], &[]);
        assert!(!plain.out.contains("iwinfo scan"), "{}", plain.out);
        for flags in [&["--neighbors"][..], &["--neighbors", "--snapshot"]] {
            let run = home.run(&[&["collect", "--dryrun"], flags].concat(), &[]);
            assert_eq!(run.code, 0, "{}", run.err);
            assert!(run.out.contains(scan), "{}", run.out);
        }
        let run = home.run(&["collect", "--dryrun", "--events", "--neighbors"], &[]);
        assert_eq!(run.code, 2, "{}", run.out);

        for (flags, permits) in [(&[][..], false), (&["--neighbors"], true)] {
            let acl = home.run(&[&["config", "acl", "--json"], flags].concat(), &[]);
            assert_eq!(acl.out.contains("\"scan\""), permits, "{}", acl.out);
        }
    }

    #[test]
    fn config_path_init_and_acl() {
        let home = Home::new();
        let path = home.run(&["config", "path"], &[]);
        assert_eq!(path.out.trim(), home.config().display().to_string());

        assert_eq!(home.run(&["config", "init"], &[]).code, 0);
        let mode = std::fs::metadata(home.config()).expect("file");
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
        std::fs::write(home.config(), "mine").expect("write");
        assert_eq!(home.run(&["config", "init"], &[]).code, 2);
        assert_eq!(
            std::fs::read_to_string(home.config()).expect("read"),
            "mine"
        );

        let json = home.run(&["config", "acl", "--json"], &[]);
        let value: serde_json::Value = serde_json::from_str(&json.out).expect("only JSON");
        assert!(value.get("wrtscope").is_some());
        let text = home.run(&["config", "acl"], &[]);
        assert!(text.out.contains("list read 'wrtscope'"));
        assert!(!text.out.contains("list write"));
        assert!(text.out.contains("/usr/share/rpcd/acl.d/wrtscope.json"));
    }

    #[test]
    fn audit_helper_prints_a_script_that_the_log_reader_knows() {
        let home = Home::new();
        let script = home.run(&["config", "audit-helper", "--script"], &[]);
        assert_eq!(script.code, 0, "{}", script.err);
        assert!(script.out.starts_with("#!/bin/sh /etc/rc.common\n"));
        let all = home.run(&["config", "audit-helper"], &[]);
        let steps = all.out.strip_prefix(&script.out).expect("script first");
        assert!(steps.contains("/etc/init.d/wrtscope-audit"), "{steps}");

        let format = script
            .out
            .split_once("--format '")
            .and_then(|(_, rest)| rest.split_once('\''))
            .expect("format")
            .0;
        let line = format.replace("%e", "MOVED_TO").replace("%f", "wireless");
        assert_eq!(
            wrtscope::events::parse(&format!("inotifywait[1]: {line}")),
            Some(wrtscope::events::Event::Written {
                package: "wireless".to_string(),
                removed: false,
            })
        );
    }

    #[test]
    fn the_starter_file_is_valid_once_a_device_is_uncommented() {
        let home = Home::new();
        assert_eq!(home.run(&["config", "init"], &[]).code, 0);
        let text = std::fs::read_to_string(home.config()).expect("read");
        let (head, block) = text.split_once("# [[device]]").expect("example");
        let block: String = block
            .lines()
            .map(|l| l.strip_prefix("# ").unwrap_or(l))
            .filter(|l| !l.starts_with("tls_pin"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(home.config(), format!("{head}[[device]]{block}\n")).expect("write");
        let run = home.run(&["collect", "--dryrun"], &[]);
        assert_eq!(run.code, 0, "{}", run.err);
    }

    #[test]
    fn bad_configs_exit_2_and_never_quote_values() {
        let home = Home::new();
        let cases = [
            format!("{DEVICE}password = \"{SECRET}\"\n"),
            format!("password = \"{SECRET}\"\n{DEVICE}"),
            format!("{DEVICE}tls_insecure = \"{SECRET}\"\n"),
            format!("{DEVICE}uplink_port = {SECRET}\n"),
            format!("{DEVICE}username = \"a\"\nusername = \"{SECRET}\"\n"),
            format!("{DEVICE}tls_pin = \"{SECRET}\"\n"),
            DEVICE.replace("\"ap\"", &format!("\"{SECRET}\"")),
            format!(
                "{DEVICE}tls_insecure = true\ntls_pin = \"sha256:{}\"\n",
                "a".repeat(64)
            ),
            format!("{DEVICE}{DEVICE}"),
            format!("{DEVICE}{}", DEVICE.replace("ap-office", "other")),
            format!(
                "{DEVICE}{}",
                DEVICE
                    .replace("ap-office", "AP_office")
                    .replace(":1\"", ":2\"")
            ),
            String::new(),
        ];
        for case in cases {
            home.write(&case);
            let run = home.run(&["collect", "--dryrun"], &[]);
            assert_eq!(run.code, 2, "{case}: {}", run.out);
            assert!(!run.err.contains(SECRET), "{}", run.err);
            assert!(!run.out.contains(SECRET), "{}", run.out);
        }
        home.write(&format!("{DEVICE}password = \"{SECRET}\"\n"));
        let run = home.run(&["collect"], &[]);
        assert!(run.err.contains("environment"), "{}", run.err);
        assert!(run.err.contains("line 8"), "{}", run.err);
    }

    #[test]
    fn a_missing_password_exits_2_and_is_logged() {
        let home = Home::new();
        home.write(DEVICE);
        let run = home.run(&["collect"], &[("WRTSCOPE_PASSWORD", "")]);
        assert_eq!(run.code, 2);
        assert!(
            run.err.contains("WRTSCOPE_PASSWORD_AP_OFFICE"),
            "{}",
            run.err
        );
        let log = std::fs::read_to_string(home.data().join("sites/home/collector_runs.jsonl"))
            .expect("run log");
        assert_eq!(log.lines().count(), 1);
    }

    #[test]
    fn all_devices_down_exits_2_without_a_snapshot() {
        let home = Home::new();
        home.write(DEVICE);
        let env = [("WRTSCOPE_PASSWORD_AP_OFFICE", SECRET)];
        let run = home.run(&["collect", "-v"], &env);
        assert_eq!(run.code, 2, "{}", run.err);
        assert!(run.out.contains("ap-office: not collected"), "{}", run.out);
        assert!(!run.out.contains(SECRET) && !run.err.contains(SECRET));
        let store = Store::open(&home.data(), &Site::parse("home").expect("site"))
            .expect("open")
            .expect("recorded");
        assert!(store.list().expect("list").is_empty());
        let (runs, _) = store.runs().expect("runs");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].failed_devices, ["ap-office"]);

        let doctor = home.run(&["doctor"], &env);
        assert_eq!(doctor.code, 1, "{}", doctor.err);
        assert!(doctor.out.contains("FAIL ap-office"), "{}", doctor.out);
        assert!(!doctor.out.contains(SECRET));
        let as_json = home.run(&["doctor", "--json"], &env);
        assert_eq!(as_json.code, 1, "{}", as_json.err);
        let value: serde_json::Value = serde_json::from_str(&as_json.out).expect("JSON");
        assert_eq!(value["ok"], false);
        let lines: String = value["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter_map(|c| {
                Some(format!(
                    "{} {}\n",
                    c["level"].as_str()?,
                    c["text"].as_str()?
                ))
            })
            .collect();
        assert_eq!(lines, doctor.out);
    }

    #[test]
    fn check_exit_codes() {
        let home = Home::new();
        home.write(DEVICE);
        let empty = home.run(&["check"], &[]);
        assert_eq!(empty.code, 0, "{}", empty.err);
        assert!(empty.out.contains("INDET"), "{}", empty.out);

        let store =
            Store::create(&home.data(), &Site::parse("home").expect("site")).expect("store");
        for _ in 0..5 {
            store
                .append_run(&RunRecord {
                    started_ms: Some(1),
                    collector: "c".to_string(),
                    ok: false,
                    failed_devices: vec!["evil\u{1b}[2J".to_string()],
                    error: None,
                })
                .expect("append");
        }
        for args in [&["check"][..], &["check", "--json"]] {
            let run = home.run(args, &[]);
            assert_eq!(run.code, 1, "{}", run.err);
            assert!(run.out.contains("collector_transport_failures"));
            assert!(!run.out.contains('\u{1b}'));
        }
    }

    #[test]
    fn doctor_fails_on_a_config_that_others_can_write() {
        let home = Home::new();
        home.write(DEVICE);
        std::fs::set_permissions(home.config(), std::fs::Permissions::from_mode(0o666))
            .expect("chmod");
        let run = home.run(&["doctor"], &[]);
        assert_eq!(run.code, 1);
        assert!(run.out.contains("FAIL config file"), "{}", run.out);
    }

    #[test]
    fn usage_errors_and_unknown_devices_exit_2() {
        let home = Home::new();
        home.write(DEVICE);
        assert_eq!(home.run(&["nope"], &[]).code, 2);
        assert_eq!(home.run(&["--help"], &[]).code, 0);
        assert_eq!(
            home.run(&["collect", "--device", "x", "--dryrun"], &[])
                .code,
            2
        );
    }
}
