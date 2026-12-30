//! The opt-in ping of a router: target, ACL, grants, collect, CLI, parser and rule 36.
//! The network is a mock ubus server on 127.0.0.1.

#[cfg(test)]
mod t {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run};
    use wrtscope::collect::{collect_device, read_events};
    use wrtscope::fingerprint::Fingerprinter;
    use wrtscope::inventory::{Device, Inventory, Role};
    use wrtscope::ping::{Ping, parse};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source, Target};
    use wrtscope::transport::{DeviceAccess, Fetched, Fetcher, Session, TlsPolicy, parse_base_url};

    const WAN: &str = "wan.health_degraded";
    const IP: &str = "192.0.2.1";
    const NAME: &str = "file.exec:ping 192.0.2.1";
    const COMMAND: &str = "/bin/ping -c 5 -W 2 -q 192.0.2.1";
    const NOW: u64 = 1_767_830_400_000;
    const QUARTER: u64 = 15 * 60_000;

    fn target() -> Target {
        IP.parse().expect("target")
    }

    // --- Target and source ---

    #[test]
    fn only_a_unicast_address_is_a_target() {
        for refused in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "127.0.0.1",
            "127.255.0.9",
        ] {
            let address: Ipv4Addr = refused.parse().expect("address");
            assert_eq!(Target::new(address), None, "{refused}");
            assert!(refused.parse::<Target>().is_err(), "{refused}");
        }
        for bad in [
            "",
            "host.example",
            "192.0.2.1 ",
            " 192.0.2.1",
            "192.0.2.1;reboot",
            "192.0.2.01",
            "192.0.2.0/24",
            "192.0.2.*",
            "::1",
            "-f",
        ] {
            assert!(bad.parse::<Target>().is_err(), "{bad:?}");
        }
        for good in ["1.1.1.1", "192.168.1.1", IP] {
            assert_eq!(good.parse::<Target>().expect(good).to_string(), good);
        }
    }

    #[test]
    fn the_source_is_one_exact_call_in_no_plan() {
        let source = Source::Ping(target());
        assert_eq!(source.name(), NAME);
        assert_eq!(Target::of_source(NAME), Some(target()));
        assert_eq!(Target::of_source("file.exec:ping 127.0.0.1"), None);
        assert_eq!(Target::of_source("file.read"), None);
        let call = source.call();
        assert_eq!((call.object.as_str(), call.method), ("file", "exec"));
        assert_eq!(
            call.args,
            json!({"command": "/bin/ping", "params": ["-c", "5", "-W", "2", "-q", IP]})
        );
        let plans = [registry::device_plan(), registry::event_plan()].concat();
        assert!(!plans.iter().any(|s| matches!(s, Source::Ping(_))));
    }

    // --- Config ---

    fn load(role: &str, extra: &str) -> Result<Inventory, String> {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("config.toml");
        let text = format!(
            "site = \"home\"\ndata_dir = \"/tmp/x\"\n[[device]]\nname = \"gw\"\n\
             url = \"https://192.0.2.2\"\nrole = \"{role}\"\n{extra}"
        );
        std::fs::write(&path, text).expect("write");
        Inventory::load(&path).map_err(|e| e.to_string())
    }

    #[test]
    fn ping_is_off_by_default_and_for_routers_only() {
        let off = load("router", "").expect("valid");
        assert_eq!(off.devices[0].ping, None);
        let on = load("router", &format!("ping = \"{IP}\"\n")).expect("valid");
        assert_eq!(on.devices[0].ping, Some(target()));
        for role in ["ap", "switch"] {
            let error = load(role, &format!("ping = \"{IP}\"\n")).unwrap_err();
            assert!(error.contains("only for the role router"), "{error}");
        }
        for bad in [
            "\"127.0.0.1\"",
            "\"224.1.2.3\"",
            "\"0.0.0.0\"",
            "\"255.255.255.255\"",
            "\"secret.example\"",
            "\"192.0.2.1;id\"",
            "3232235777",
        ] {
            let error = load("router", &format!("ping = {bad}\n")).unwrap_err();
            assert!(!error.contains(bad.trim_matches('"')), "{error}");
        }
    }

    // --- Parser ---

    fn reply(stdout: &str) -> Value {
        json!({"code": 0, "stdout": stdout, "stderr": ""})
    }

    fn busybox(sent: u32, received: u32, avg: &str) -> String {
        let times = if received == 0 {
            String::new()
        } else {
            format!("round-trip min/avg/max = 0.100/{avg}/999.000 ms\n")
        };
        format!(
            "PING {IP} ({IP}): 56 data bytes\n\n--- {IP} ping statistics ---\n\
             {sent} packets transmitted, {received} packets received, 0% packet loss\n{times}"
        )
    }

    #[test]
    fn busybox_and_iputils_are_read() {
        let ping = |sent, received, avg_ms| {
            Some(Ping {
                sent,
                received,
                avg_ms,
            })
        };
        assert_eq!(
            parse(&reply(&busybox(5, 5, "3.374"))),
            ping(5, 5, Some(3.374))
        );
        let lost = json!({"code": 1, "stdout": busybox(5, 0, "")});
        assert_eq!(parse(&lost), ping(5, 0, None));
        let iputils = "--- x ping statistics ---\n\
            5 packets transmitted, 5 received, 0% packet loss, time 4005ms\n\
            rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms\n";
        assert_eq!(parse(&reply(iputils)), ping(5, 5, Some(2.2)));
        let errors = "5 packets transmitted, 0 received, +5 errors, 100% packet loss\n";
        assert_eq!(parse(&reply(errors)), ping(5, 0, None));
    }

    #[test]
    fn hostile_text_is_not_readable() {
        for text in [
            "",
            "ping: sendto: Network unreachable\n",
            " packets transmitted, ",
            "x packets transmitted, 5 packets received, 0%\n",
            "5 packets transmitted, x packets received, 0%\n",
            "5 packets transmitted, 5 packets\n",
            "-5 packets transmitted, 0 received, 0%\n",
            "99999999999999999999 packets transmitted, 1 received, 0%\n",
            &busybox(0, 0, ""),
            &busybox(5, 6, "1.0"),
            &busybox(5, 5, "inf"),
            &busybox(5, 5, "NaN"),
            &busybox(5, 5, "-1.0"),
            &busybox(5, 5, "é"),
            "5 packets transmitted, 5 received, 0%\nrtt min/avg/max/mdev = \n",
            "5 packets transmitted, 5 received, 0%\nround-trip min/avg/max = 1.0\n",
        ] {
            assert_eq!(parse(&reply(text)), None, "{text:?}");
        }
        for body in [json!({}), json!({"stdout": 5}), json!([]), Value::Null] {
            assert_eq!(parse(&body), None, "{body}");
        }
    }

    // --- Grants, with a mock server ---

    type Handler = Arc<dyn Fn(&str, &str) -> Value + Send + Sync>;

    /// Answers each call with `handler(object, method)`, which is the `result` array.
    fn serve(handler: Handler) -> (String, Arc<Mutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let shared = seen.clone();
        thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let (handler, seen) = (handler.clone(), shared.clone());
                thread::spawn(move || {
                    let mut reader = BufReader::new(tcp);
                    loop {
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            let lower = line.to_ascii_lowercase();
                            if let Some(v) = lower.strip_prefix("content-length:") {
                                length = v.trim().parse().expect("length");
                            }
                        }
                        let mut body = vec![0; length];
                        if reader.read_exact(&mut body).is_err() {
                            return;
                        }
                        let request: Value = serde_json::from_slice(&body).expect("JSON");
                        seen.lock().expect("lock").push(request.clone());
                        let object = request["params"][1].as_str().unwrap_or("");
                        let method = request["params"][2].as_str().unwrap_or("");
                        let result = handler(object, method);
                        let out = json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                            .to_string();
                        let head =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", out.len());
                        if reader
                            .get_mut()
                            .write_all(format!("{head}{out}").as_bytes())
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (url, seen)
    }

    fn login_ok(acls: &Value) -> Value {
        json!([0, {"ubus_rpc_session": "0123456789abcdef0123456789abcdef", "acls": acls}])
    }

    fn grants(acls: Value) -> Vec<String> {
        let (url, _) = serve(Arc::new(move |_, method| match method {
            "login" => login_ok(&acls),
            _ => json!([0]),
        }));
        let access = DeviceAccess {
            url: parse_base_url(&url, true).expect("url"),
            username: "wrtscope".into(),
            password: "test".into(),
            tls: TlsPolicy::Verify,
            timeout: Duration::from_secs(5),
        };
        Session::connect(&access).expect("login").write_grants()
    }

    #[test]
    fn the_acl_with_a_ping_is_read_only() {
        let acl = registry::acl(true, Some(target()));
        let read = &acl["wrtscope"]["read"];
        let acls = json!({"ubus": read["ubus"], "file": read["file"]});
        assert_eq!(grants(acls), Vec::<String>::new());
        // More than one target.
        let two = json!({"ubus": {"file": ["exec"]}, "file": {
            COMMAND: ["exec"], "/bin/ping -c 5 -W 2 -q 1.1.1.1": ["exec"]}});
        assert_eq!(grants(two), Vec::<String>::new());
    }

    #[test]
    fn any_other_exec_is_a_write() {
        for object in [
            "/bin/ping",
            "/bin/ping *",
            "/bin/ping*",
            "/bin/sh",
            "/bin/ping -c 5 -W 2 -q *",
            "/bin/ping -c 5 -W 2 -q 192.0.2.?",
            "/bin/ping -c 5 -W 2 -q 192.0.2.[1]",
            "/bin/ping -c 5 -W 2 -q 192.0.2.1*",
            "/bin/ping -c 5 -W 2 -q 192.0.2.1 ",
            "/bin/ping -c 5 -W 2 -q 192.0.2.1 -f",
            "/bin/ping -c 5 -W 2 -q -f 192.0.2.1",
            "/bin/ping -c 500 -W 2 -q 192.0.2.1",
            "/bin/ping -c 5 -W 2 192.0.2.1",
            "/bin/ping  -c 5 -W 2 -q 192.0.2.1",
            "/usr/bin/ping -c 5 -W 2 -q 192.0.2.1",
            "/bin/ping -c 5 -W 2 -q 127.0.0.1",
            "/bin/ping -c 5 -W 2 -q 255.255.255.255",
            "/bin/ping -c 5 -W 2 -q example.org",
        ] {
            let got = grants(json!({"ubus": {"file": ["exec"]}, "file": {object: ["exec"]}}));
            assert_eq!(
                got,
                [format!("file {object} exec"), "ubus file exec".to_string()],
                "{object:?}"
            );
        }
        // Without the command in the scope `file`, `file exec` is not limited.
        for files in [
            json!({}),
            json!({COMMAND: ["read"]}),
            json!({COMMAND: "exec"}),
        ] {
            let got = grants(json!({"ubus": {"file": ["exec"]}, "file": files}));
            assert!(got.contains(&"ubus file exec".to_string()), "{got:?}");
        }
        assert_eq!(
            grants(json!({"ubus": {"file": ["exec"]}})),
            ["ubus file exec"]
        );
        // The good command does not permit anything beside it.
        let got = grants(json!({
            "ubus": {"file": ["exec", "write", "*"], "fil*": ["exec"], "system": ["exec"]},
            "file": {COMMAND: ["exec", "write"], "/bin/sh": ["exec"]},
            "uci": {COMMAND: ["exec"]},
        }));
        assert_eq!(
            got,
            [
                format!("file {COMMAND} write"),
                "file /bin/sh exec".to_string(),
                "ubus fil* exec".to_string(),
                "ubus file *".to_string(),
                "ubus file write".to_string(),
                "ubus system exec".to_string(),
                format!("uci {COMMAND} exec"),
            ]
        );
    }

    // --- Collect ---

    /// One radio with one AP interface; the ping is refused.
    struct Fake;

    impl Fetcher for Fake {
        fn fetch(&self, source: &Source) -> Fetched {
            let (outcome, body) = match source {
                Source::WirelessStatus => (
                    FetchOutcome::Ok,
                    Some(json!({"radio0": {"interfaces":
                        [{"ifname": "w0", "config": {"mode": "ap"}}]}})),
                ),
                Source::Ping(_) => (FetchOutcome::Denied, None),
                _ => (FetchOutcome::Absent, None),
            };
            Fetched {
                record: record(&source.name(), outcome),
                body,
            }
        }
    }

    fn device(ping: Option<Target>) -> Device {
        Device {
            name: "gw".to_string(),
            url: http::Uri::from_static("https://192.0.2.2"),
            role: Role::Router,
            username: "wrtscope".to_string(),
            tls: TlsPolicy::Verify,
            uplink_port: None,
            apply_username: None,
            ping,
        }
    }

    #[test]
    fn the_ping_runs_after_the_interfaces_and_before_the_scan() {
        let secrets = Fingerprinter::from_key([1; 32]);
        let got = collect_device(&device(Some(target())), || Ok(Fake), &secrets, true);
        let sources: Vec<&str> = got.records.iter().map(|r| r.source.as_str()).collect();
        let tail = &sources[sources.len() - 3..];
        assert_eq!(tail, ["hostapd.get_clients:w0", NAME, "iwinfo.scan:w0"]);
        assert_eq!(got.planned, sources);

        let off = collect_device(&device(None), || Ok(Fake), &secrets, false);
        assert!(off.planned.iter().all(|s| Target::of_source(s).is_none()));

        let sent = Mutex::new(Vec::new());
        struct Log<'a>(&'a Mutex<Vec<Source>>);
        impl Fetcher for Log<'_> {
            fn fetch(&self, source: &Source) -> Fetched {
                self.0.lock().expect("lock").push(source.clone());
                Fake.fetch(source)
            }
        }
        read_events(&device(Some(target())), || Ok(Log(&sent)), &secrets);
        assert_eq!(*sent.lock().expect("lock"), registry::event_plan());
    }

    // --- The binary ---

    fn cli(dir: &Path, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
            .env_clear()
            .env("HOME", dir)
            .env("WRTSCOPE_CONFIG", dir.join("config.toml"))
            .env("WRTSCOPE_PASSWORD", "test")
            .args(args)
            .output()
            .expect("run");
        (
            out.status.code().expect("exit code"),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn configure(dir: &Path, url: &str, extra: &str) {
        let path = dir.join("config.toml");
        let text = format!(
            "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"gw\"\nurl = \"{url}\"\n\
             role = \"router\"\nallow_http = true\n{extra}",
            dir.join("data").display()
        );
        std::fs::write(&path, text).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    #[test]
    fn dryrun_shows_the_ping_only_when_set() {
        let dir = tempfile::tempdir().expect("dir");
        let call = "file exec {\"command\":\"/bin/ping\"";
        configure(dir.path(), "https://192.0.2.2", "");
        let (code, out, _) = cli(dir.path(), &["collect", "--dryrun"]);
        assert_eq!(code, 0);
        assert!(!out.contains("file exec"), "{out}");
        configure(
            dir.path(),
            "https://192.0.2.2",
            &format!("ping = \"{IP}\"\n"),
        );
        let (code, out, _) = cli(dir.path(), &["collect", "--dryrun"]);
        assert_eq!(code, 0);
        assert_eq!(out.matches(call).count(), 1, "{out}");
        let (_, out, _) = cli(dir.path(), &["collect", "--dryrun", "--events"]);
        assert!(!out.contains("file exec"), "{out}");
    }

    #[test]
    fn config_acl_prints_the_ping_entry() {
        let dir = tempfile::tempdir().expect("dir");
        for neighbors in [false, true] {
            let mut args = vec!["config", "acl", "--json", "--ping", IP];
            args.extend(neighbors.then_some("--neighbors"));
            let (code, out, err) = cli(dir.path(), &args);
            assert_eq!(code, 0, "{err}");
            let acl: Value = serde_json::from_str(&out).expect("JSON");
            assert_eq!(acl, registry::acl(neighbors, Some(target())));
        }
        for bad in [
            &["--ping", "127.0.0.1"][..],
            &["--ping", "192.0.2.1 -f"],
            &["--ping", IP, "--apply"],
        ] {
            let (code, out, _) = cli(dir.path(), &[&["config", "acl"], bad].concat());
            assert_eq!(code, 2, "{bad:?}: {out}");
            assert!(out.is_empty(), "{out}");
        }
    }

    #[test]
    fn a_refused_ping_gives_one_warning() {
        let (url, seen) = serve(Arc::new(|object, method| match (object, method) {
            (_, "login") => login_ok(&json!({})),
            ("file", "exec") => json!([6]),
            _ => json!([0]),
        }));
        let dir = tempfile::tempdir().expect("dir");
        configure(dir.path(), &url, "");
        let (_, _, quiet) = cli(dir.path(), &["collect", "--snapshot"]);
        assert!(!quiet.contains("ping"), "{quiet}");
        configure(dir.path(), &url, &format!("ping = \"{IP}\"\n"));
        let (code, _, warned) = cli(dir.path(), &["collect", "--snapshot"]);
        assert_eq!(code, 0, "{warned}");
        assert_eq!(warned.matches("a ping was refused").count(), 1, "{warned}");
        assert!(warned.contains("`wrtscope config acl --ping"), "{warned}");
        let requests = seen.lock().expect("lock");
        let sent = requests.iter().filter(|r| r["params"][2] == "exec").count();
        assert_eq!(sent, 1);
    }

    #[test]
    fn a_run_logs_in_one_time_but_not_across_scans() {
        let cases: [(&[&str], usize); 4] = [
            (&[], 1),
            (&["--snapshot"], 1),
            (&["--events"], 1),
            (&["--neighbors"], 2),
        ];
        for (args, logins) in cases {
            let (url, seen) = serve(Arc::new(|_, method| match method {
                "login" => login_ok(&json!({})),
                _ => json!([0]),
            }));
            let dir = tempfile::tempdir().expect("dir");
            configure(dir.path(), &url, "");
            let args = [&["collect"], args].concat();
            cli(dir.path(), &args);
            let count = |method: &str| {
                let requests = seen.lock().expect("lock");
                requests.iter().filter(|r| r["params"][2] == method).count()
            };
            assert_eq!(count("login"), logins, "{args:?}");
            assert_eq!(count("destroy"), logins, "{args:?}");
            let log = usize::from(!args.contains(&"--snapshot"));
            let read = |r: &&Value| r["params"][1] == "log";
            let sent = seen.lock().expect("lock").iter().filter(read).count();
            assert_eq!(sent, log, "{args:?}");
            let (_, out, _) = cli(dir.path(), &[&args[..], &["--dryrun"]].concat());
            assert_eq!(out.matches("session login").count(), logins, "{out}");
            assert_eq!(out.matches("session destroy").count(), logins, "{out}");
            assert_eq!(out.matches("log read").count(), log, "{out}");
        }
    }

    // --- Rule 36 ---

    fn record(source: &str, outcome: FetchOutcome) -> FetchRecord {
        FetchRecord {
            source: source.to_string(),
            outcome,
            sent_ms: None,
            elapsed_ms: 0,
        }
    }

    /// What one snapshot of the router has for the ping.
    #[derive(Clone)]
    enum Read1 {
        /// Received of 5 packets, and the average in ms.
        Got(u32, f64),
        /// The same, of another target.
        Other(u32, f64),
        Outcome(FetchOutcome),
        Text(&'static str),
        /// What the command wrote to stderr after its first line.
        Error(&'static str),
        Off,
    }

    fn ok() -> Read1 {
        Read1::Got(5, 3.0)
    }

    fn router(read: &Read1) -> DeviceSnapshot {
        let mut responses = Map::new();
        responses.insert(
            "network.interface.dump".into(),
            json!({"interface": [{"interface": "wan", "up": true, "uptime": 5,
                "route": [{"target": "0.0.0.0", "mask": 0}]}]}),
        );
        responses.insert("mwan3.status".into(), json!({"interfaces": {}}));
        let mut records: Vec<FetchRecord> = responses
            .keys()
            .map(|s| record(s, FetchOutcome::Ok))
            .collect();
        let name = match read {
            Read1::Other(..) => "file.exec:ping 198.51.100.7",
            _ => NAME,
        };
        let (outcome, body) = match read {
            Read1::Got(received, avg) | Read1::Other(received, avg) => (
                Some(FetchOutcome::Ok),
                Some(reply(&busybox(5, *received, &avg.to_string()))),
            ),
            Read1::Outcome(outcome) => (Some(outcome.clone()), None),
            Read1::Text(text) => (Some(FetchOutcome::Ok), Some(reply(text))),
            Read1::Error(text) => {
                let first = format!("PING {IP} ({IP}): 56 data bytes\n");
                let body = json!({"code": 1, "stdout": first, "stderr": text});
                (Some(FetchOutcome::Ok), Some(body))
            }
            Read1::Off => (None, None),
        };
        let mut planned = Vec::new();
        if let Some(outcome) = outcome {
            planned.push(name.to_string());
            records.push(record(name, outcome));
        }
        if let Some(body) = body {
            responses.insert(name.into(), body);
        }
        DeviceSnapshot {
            name: "gw".into(),
            id: None,
            role: "router".into(),
            connect_error: None,
            clock_skew_ms: None,
            planned,
            records,
            responses,
        }
    }

    /// One snapshot each 15 minutes, oldest first.
    fn snapshots(reads: &[Read1]) -> Vec<Snapshot> {
        let count = reads.len() as u64;
        reads
            .iter()
            .zip(0..count)
            .map(|(read, n)| Snapshot {
                schema: SCHEMA,
                collector: "c".into(),
                site: "s".into(),
                taken_ms: NOW - (count - 1 - n) * QUARTER,
                devices: vec![router(read)],
            })
            .collect()
    }

    fn check(reads: &[Read1]) -> Report {
        run(&snapshots(reads), &[], &[])
    }

    fn findings(report: &Report) -> Vec<&Finding> {
        report.findings.iter().filter(|f| f.rule() == WAN).collect()
    }

    /// The reasons other than the one about the log, which these snapshots do not have.
    fn reasons(report: &Report) -> Vec<&str> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == WAN && i.reason != "gw: no log is recorded")
            .map(|i| i.reason.as_str())
            .collect()
    }

    fn quiet(reads: &[Read1]) {
        let report = check(reads);
        assert!(findings(&report).is_empty(), "{report:#?}");
        assert!(reasons(&report).is_empty(), "{report:#?}");
    }

    fn fires(reads: &[Read1], what: &str, parts: &[&str]) {
        let report = check(reads);
        let [finding] = findings(&report)[..] else {
            panic!("{report:#?}");
        };
        assert_eq!(finding.severity(), Severity::Warn);
        assert_eq!(finding.summary(), format!("gw: the ping to {IP} {what}"));
        let text = finding.evidence().join("\n");
        for part in parts.iter().chain(&["the target itself can drop"]) {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
    }

    #[test]
    fn a_good_ping_is_quiet() {
        quiet(&[ok(), ok(), ok()]);
    }

    #[test]
    fn sustained_latency_needs_three_reads_at_50() {
        let at = |ms| Read1::Got(5, ms);
        fires(
            &[at(50.0), at(50.0), at(50.0)],
            "is slow",
            &["50.0, 50.0, 50.0 ms", "threshold: 50 ms"],
        );
        quiet(&[at(50.0), at(49.9), at(50.0)]);
        quiet(&[at(99.9), at(99.9)]);
        // Only the 3 newest count.
        quiet(&[at(60.0), at(60.0), at(60.0), ok()]);
        // A read with no time is passed over.
        fires(
            &[at(60.0), at(60.0), Read1::Got(0, 0.0), at(60.0)],
            "is slow and loses packets",
            &["60.0, 60.0, 60.0 ms"],
        );
    }

    #[test]
    fn one_read_at_100_is_slow() {
        fires(
            &[Read1::Got(5, 100.0)],
            "is slow",
            &["newest read: 100.0 ms", "threshold: 100 ms"],
        );
        quiet(&[Read1::Got(5, 99.9)]);
        quiet(&[Read1::Got(5, 500.0), ok()]);
    }

    #[test]
    fn three_lost_packets_in_12_reads() {
        let one = Read1::Got(4, 3.0);
        quiet(&[one.clone(), one.clone()]);
        fires(
            &[one.clone(), one.clone(), one.clone()],
            "loses packets",
            &["3 of 15 packets lost", "threshold: 3 in 12 reads"],
        );
        // The first of 12 reads still counts, the read before it does not.
        let mut reads = vec![Read1::Got(2, 3.0)];
        reads.extend(vec![ok(); 11]);
        fires(&reads, "loses packets", &["3 of 60 packets lost"]);
        reads.push(ok());
        quiet(&reads);
        // A read that cannot be used does not take a place in the window.
        let mut reads = vec![Read1::Got(2, 3.0)];
        reads.extend(vec![Read1::Text("no statistics"); 3]);
        reads.extend(vec![ok(); 11]);
        fires(&reads, "loses packets", &["3 of 60 packets lost"]);
    }

    #[test]
    fn a_newest_read_that_lost_all_warns() {
        fires(
            &[ok(), Read1::Got(0, 0.0)],
            "loses packets",
            &["5 of 10 packets lost", "newest read got no reply"],
        );
    }

    #[test]
    fn a_ping_that_is_not_set_is_indet() {
        let report = check(&[Read1::Off]);
        assert!(findings(&report).is_empty(), "{report:#?}");
        assert_eq!(
            reasons(&report),
            [
                "gw: latency and loss are not measured: set ping for this device in the config, \
                 and install the ACL from `wrtscope config acl --ping`"
            ]
        );
        // Old reads do not count once the ping is off.
        let report = check(&[Read1::Got(0, 0.0), Read1::Off]);
        assert!(findings(&report).is_empty(), "{report:#?}");
    }

    #[test]
    fn a_ping_that_gave_nothing_is_indet() {
        for (read, part) in [
            (
                Read1::Outcome(FetchOutcome::Denied),
                "refused by the ACL: install the ACL from `wrtscope config acl --ping`",
            ),
            (Read1::Outcome(FetchOutcome::Absent), "rpcd-mod-file"),
            (
                Read1::Outcome(FetchOutcome::Failed {
                    reason: "timed out".into(),
                }),
                "timed out",
            ),
            (Read1::Text("garbage"), "the reply is not readable"),
            (
                Read1::Error("ping: permission denied\n"),
                "the reply is not readable",
            ),
            (
                Read1::Error("ping: sendto: Network unreachable\n"),
                "the router had no route to the target",
            ),
            (
                Read1::Error("ping: connect: Network is unreachable\n"),
                "the router had no route to the target",
            ),
        ] {
            let report = check(&[read]);
            assert!(findings(&report).is_empty(), "{report:#?}");
            let [reason] = reasons(&report)[..] else {
                panic!("{report:#?}");
            };
            assert!(
                reason.starts_with(&format!("gw: {NAME}")) && reason.contains(part),
                "{reason}"
            );
        }
    }

    #[test]
    fn only_reads_of_the_newest_target_count() {
        let other = Read1::Other(0, 0.0);
        quiet(&[other.clone(), other.clone(), other, ok()]);
    }

    #[test]
    fn a_router_without_connection_has_one_reason() {
        let mut all = snapshots(&[ok(), ok()]);
        let down = &mut all[1].devices[0];
        down.connect_error = Some("timed out".into());
        down.planned.clear();
        down.records.clear();
        down.responses.clear();
        let report = run(&all, &[], &[]);
        assert_eq!(reasons(&report), ["gw: no connection: timed out"]);
    }

    /// The interface finding of a WAN that went down, with and without a ping.
    #[test]
    fn the_interface_finding_says_when_nothing_is_measured() {
        for (read, unmeasured) in [(ok(), false), (Read1::Off, true)] {
            let mut all = snapshots(&[read.clone(), read]);
            all[1].devices[0].responses["network.interface.dump"] =
                json!({"interface": [{"interface": "wan", "up": false}]});
            let report = run(&all, &[], &[]);
            let [finding] = findings(&report)[..] else {
                panic!("{report:#?}");
            };
            let says = finding
                .evidence()
                .iter()
                .any(|e| e == "latency and loss are not measured");
            assert_eq!(says, unmeasured, "{finding:?}");
        }
    }

    /// A slow ping does not answer for the log, and is not merged with the interface.
    #[test]
    fn a_ping_finding_leaves_the_doubt_about_the_log() {
        let report = check(&[Read1::Got(5, 200.0)]);
        assert_eq!(findings(&report).len(), 1);
        assert!(
            report
                .indeterminate
                .iter()
                .any(|i| i.reason == "gw: no log is recorded")
        );
    }

    // --- The usual values of a link ---

    /// `count` reads of 5 replies in `ms`.
    fn steady(count: usize, ms: f64) -> Vec<Read1> {
        vec![Read1::Got(5, ms); count]
    }

    /// Each finding of the rule: severity and summary without the start.
    fn judged(reads: &[Read1]) -> Vec<(Severity, String)> {
        let report = check(reads);
        assert!(reasons(&report).is_empty(), "{report:#?}");
        let start = format!("gw: the ping to {IP} ");
        findings(&report)
            .iter()
            .map(|f| (f.severity(), f.summary().replace(&start, "")))
            .collect()
    }

    fn one(severity: Severity, what: &str) -> Vec<(Severity, String)> {
        vec![(severity, what.to_string())]
    }

    fn evidence(reads: &[Read1], parts: &[&str]) {
        let report = check(reads);
        let text: Vec<String> = findings(&report)
            .iter()
            .map(|f| f.evidence().join("\n"))
            .collect();
        let text = text.join("\n");
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
    }

    #[test]
    fn a_link_that_is_always_slow_is_a_note() {
        let reads = steady(20, 600.0);
        assert_eq!(judged(&reads), one(Severity::Info, "is slow as usual"));
        evidence(
            &reads,
            &[
                "usual latency of this link: median 600.0 ms, p90 600.0 ms in 12 earlier reads",
                "threshold: 50 ms in each",
                "normal for a satellite or a cellular link",
                "a problem for a cable or fiber link",
                "the target itself can drop",
                "earlier reads window: 2026-01-07T19:15:00Z to 2026-01-07T22:00:00Z",
            ],
        );
        let report = check(&reads);
        assert!(
            findings(&report)[0].falsifier().contains("below 50 ms"),
            "{report:#?}"
        );
        assert_eq!(
            judged(&steady(15, 50.0)),
            one(Severity::Info, "is slow as usual")
        );
        assert!(judged(&steady(15, 49.9)).is_empty());
    }

    #[test]
    fn usual_latency_needs_12_older_reads() {
        let reads = steady(14, 600.0);
        assert_eq!(judged(&reads), one(Severity::Warn, "is slow"));
        evidence(
            &reads,
            &["the usual latency of this link is not known yet: 11 earlier reads, 12 are needed"],
        );
        assert_eq!(
            judged(&steady(15, 600.0)),
            one(Severity::Info, "is slow as usual")
        );
        // A read with no time is not an earlier read.
        let mut reads = steady(14, 600.0);
        reads.insert(0, Read1::Got(0, 0.0));
        evidence(&reads, &["11 earlier reads, 12 are needed"]);
    }

    #[test]
    fn a_slow_link_that_gets_much_slower_warns() {
        let after = |count, ms| [steady(17, 600.0), steady(count, ms)].concat();
        // Each of 3 reads above 1.5 times the usual p90.
        let reads = after(3, 1500.0);
        assert_eq!(judged(&reads), one(Severity::Warn, "is slow"));
        evidence(
            &reads,
            &[
                "1500.0, 1500.0, 1500.0 ms",
                "median 600.0 ms, p90 600.0 ms in 12 earlier reads",
            ],
        );
        assert_eq!(judged(&after(3, 900.1)), one(Severity::Warn, "is slow"));
        assert_eq!(
            judged(&after(3, 900.0)),
            one(Severity::Info, "is slow as usual")
        );
        let mixed = [after(2, 1000.0), steady(1, 900.0)].concat();
        assert_eq!(judged(&mixed), one(Severity::Info, "is slow as usual"));
        // One read above 3 times the usual p90.
        assert_eq!(judged(&after(1, 1800.1)), one(Severity::Warn, "is slow"));
        assert_eq!(
            judged(&after(1, 1800.0)),
            one(Severity::Info, "is slow as usual")
        );
    }

    #[test]
    fn a_fast_link_is_judged_as_before() {
        let after = |usual, count, ms| [steady(15, usual), steady(count, ms)].concat();
        assert_eq!(
            judged(&after(20.0, 3, 60.0)),
            one(Severity::Warn, "is slow")
        );
        assert_eq!(
            judged(&after(33.0, 3, 50.0)),
            one(Severity::Warn, "is slow")
        );
        assert_eq!(
            judged(&after(34.0, 3, 50.0)),
            one(Severity::Info, "is slow as usual")
        );
        assert_eq!(
            judged(&after(33.0, 1, 100.0)),
            one(Severity::Warn, "is slow")
        );
        assert_eq!(
            judged(&after(34.0, 1, 100.0)),
            one(Severity::Info, "is slow as usual")
        );
    }

    #[test]
    fn jitter_of_a_cellular_link_does_not_warn() {
        let values = [60.0, 250.0, 90.0, 180.0, 70.0, 240.0];
        let reads: Vec<Read1> = values
            .iter()
            .cycle()
            .take(30)
            .map(|ms| Read1::Got(5, *ms))
            .collect();
        for end in 15..=30 {
            assert_eq!(
                judged(&reads[..end]),
                one(Severity::Info, "is slow as usual"),
                "{end}"
            );
        }
    }

    #[test]
    fn a_link_that_is_fast_again_is_quiet() {
        // It was slow for some reads, and it is fast now.
        let reads = [steady(12, 20.0), steady(3, 60.0), steady(3, 20.0)].concat();
        assert!(judged(&reads).is_empty());
    }

    #[test]
    fn a_slow_drift_stays_visible() {
        let reads: Vec<Read1> = (0..30)
            .map(|n| Read1::Got(5, 20.0 + 10.0 * f64::from(n)))
            .collect();
        assert_eq!(judged(&reads), one(Severity::Warn, "is slow"));
    }

    /// A link that became slow and stays slow is never without a finding.
    #[test]
    fn a_lasting_step_stays_visible() {
        let mut warned = 0;
        for slow in 3..=88 {
            let reads = [steady(100 - slow, 20.0), steady(slow, 200.0)].concat();
            let found = judged(&reads);
            assert_eq!(found.len(), 1, "{slow}");
            warned += usize::from(found[0].0 == Severity::Warn);
        }
        // For half a day.
        assert!(warned >= 48, "{warned}");
    }

    #[test]
    fn another_target_starts_the_usual_values_anew() {
        let reads = [vec![Read1::Other(5, 600.0); 20], steady(14, 600.0)].concat();
        assert_eq!(judged(&reads), one(Severity::Warn, "is slow"));
        evidence(&reads, &["11 earlier reads, 12 are needed"]);
    }

    /// `count` reads that lose one packet in each `each` reads.
    fn losing(count: usize, each: usize, ms: f64) -> Vec<Read1> {
        (0..count)
            .map(|n| Read1::Got(if n % each == 0 { 4 } else { 5 }, ms))
            .collect()
    }

    #[test]
    fn loss_is_relative_to_the_usual_share() {
        // 5 % before and 5 % now.
        let reads = losing(52, 4, 3.0);
        assert_eq!(
            judged(&reads),
            one(Severity::Info, "loses packets as usual")
        );
        evidence(
            &reads,
            &[
                "3 of 60 packets lost in the 12 newest readable reads",
                "usual loss of this link: 5 of 100 packets (5.0%) in 20 earlier reads",
                "loss now: 5.0%",
                "some loss is normal for a link that moves",
            ],
        );
        // 20 % now.
        let now = |lossy: usize| {
            let mut reads = losing(40, 4, 3.0);
            reads.extend(vec![Read1::Got(4, 3.0); lossy]);
            reads.extend(vec![ok(); 12 - lossy]);
            reads
        };
        assert_eq!(judged(&now(12)), one(Severity::Warn, "loses packets"));
        // 10 % is 2 times the usual share, which is not more than that.
        assert_eq!(
            judged(&now(6)),
            one(Severity::Info, "loses packets as usual")
        );
        assert_eq!(judged(&now(7)), one(Severity::Warn, "loses packets"));
        // Fewer than 3 lost packets are never a finding.
        assert!(judged(&now(2)).is_empty());
    }

    #[test]
    fn usual_loss_needs_12_older_reads() {
        let reads = losing(23, 4, 3.0);
        assert_eq!(judged(&reads), one(Severity::Warn, "loses packets"));
        evidence(
            &reads,
            &["the usual loss of this link is not known yet: 11 earlier reads, 12 are needed"],
        );
        assert_eq!(
            judged(&losing(24, 4, 3.0)),
            one(Severity::Info, "loses packets as usual")
        );
    }

    #[test]
    fn a_total_loss_warns_unless_it_is_usual() {
        let after = |zeros: usize| {
            let mut reads = vec![Read1::Got(0, 0.0); zeros];
            reads.extend(vec![ok(); 40 - zeros + 11]);
            reads.push(Read1::Got(0, 0.0));
            reads
        };
        // At most 10 % of the earlier reads got no reply: it is not usual.
        assert_eq!(judged(&after(0)), one(Severity::Warn, "loses packets"));
        assert_eq!(judged(&after(2)), one(Severity::Warn, "loses packets"));
        evidence(&after(2), &["the newest read got no reply"]);
        assert_eq!(
            judged(&after(3)),
            one(Severity::Info, "loses packets as usual")
        );
        evidence(&after(3), &["the newest read got no reply"]);
    }

    #[test]
    fn a_warning_and_a_note_are_two_findings() {
        let slow = [losing(40, 4, 20.0), vec![Read1::Got(4, 200.0); 3]].concat();
        assert_eq!(
            judged(&slow),
            [
                (Severity::Warn, "is slow".to_string()),
                (Severity::Info, "loses packets as usual".to_string())
            ]
        );
        let lossy = [steady(28, 600.0), vec![Read1::Got(4, 600.0); 12]].concat();
        assert_eq!(
            judged(&lossy),
            [
                (Severity::Info, "is slow as usual".to_string()),
                (Severity::Warn, "loses packets".to_string())
            ]
        );
        assert_eq!(
            judged(&losing(40, 4, 600.0)),
            one(
                Severity::Info,
                "is slow as usual and loses packets as usual"
            )
        );
        let both = [
            steady(28, 20.0),
            vec![Read1::Got(4, 20.0); 9],
            vec![Read1::Got(4, 200.0); 3],
        ]
        .concat();
        assert_eq!(
            judged(&both),
            one(Severity::Warn, "is slow and loses packets")
        );
    }
}
