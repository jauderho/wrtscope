//! The sequence of one change, against a fake device that acts as rpcd 25.12.7 was seen to act.
//! Each fault must end in the old config, in the new one after all checks, or in `Open`.

#[cfg(test)]
mod t {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use serde_json::{Value, json};
    use wrtscope::action::{self, Channel, RadioName, WriteCall};
    use wrtscope::apply::{
        CHANGE_SCHEMA, Change, Clock, End, Order, State, WriteError, Writer, all_on_air, blocked,
        current, resolved, run, timeout_s,
    };
    use wrtscope::fingerprint::Fingerprinter;
    use wrtscope::propose::{config_hash, config_hash_with};
    use wrtscope::record::{FetchOutcome, FetchRecord};
    use wrtscope::registry::Source;
    use wrtscope::store::Store;
    use wrtscope::transport::{Fetched, Fetcher};
    use wrtscope::types::{Mac, Site};
    use wrtscope::uci;

    const T0: u64 = 1_768_046_400_000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// hostapd does not come up on the new channel.
        Silent,
        /// The radio takes another channel.
        WrongChannel,
        /// One of the two interfaces does not come back.
        OneMissing,
        RadarCheck,
        /// No call gets through from the apply on, for so many seconds.
        Cut(u32),
        /// Done, but the answer is lost.
        ApplyLost,
        /// Never arrives.
        ApplyDropped,
        /// Another rollback is pending.
        ApplyRefused,
        SetRefused,
        ConfirmLost,
        ConfirmDropped,
        RollbackDropped,
        /// rpcd restarts: the timer and the saved files are gone.
        Restart,
        /// Someone applies without rollback: the saved files are gone, and the timer runs.
        OtherApply,
        /// Someone edits the file in the window.
        Edited,
        /// The session of the write login ends in the window.
        Expired,
    }

    struct Device {
        now: Cell<u32>,
        faults: Vec<Fault>,
        /// The channel in the file.
        file: RefCell<String>,
        country: RefCell<String>,
        staged: RefCell<Option<String>>,
        saved: RefCell<Option<String>>,
        timer: Cell<Option<u32>>,
        applied_at: Cell<Option<u32>>,
        sent: RefCell<Vec<&'static str>>,
    }

    impl Device {
        fn new(faults: &[Fault]) -> Self {
            Self {
                now: Cell::new(5),
                faults: faults.to_vec(),
                file: RefCell::new("36".to_string()),
                country: RefCell::new("DE".to_string()),
                staged: RefCell::new(None),
                saved: RefCell::new(None),
                timer: Cell::new(None),
                applied_at: Cell::new(None),
                sent: RefCell::new(Vec::new()),
            }
        }

        fn has(&self, fault: Fault) -> bool {
            self.faults.contains(&fault)
        }

        /// The device does what it does without us.
        fn tick(&self) {
            if self.timer.get().is_some_and(|end| self.now.get() >= end) {
                self.restore();
            }
            if self.applied_at.get().is_some_and(|at| self.now.get() > at) {
                if self.has(Fault::Restart) {
                    self.timer.set(None);
                    self.saved.replace(None);
                }
                if self.has(Fault::OtherApply) {
                    self.saved.replace(None);
                }
                if self.has(Fault::Edited) && self.timer.get().is_some() {
                    self.country.replace("FR".to_string());
                }
            }
        }

        fn restore(&self) {
            self.timer.set(None);
            if let Some(old) = self.saved.take() {
                // The whole file comes back, so an edit in the window is lost.
                self.country.replace("DE".to_string());
                // rpcd stages the value again in the session that applied it.
                let new = self.file.replace(old);
                self.staged.replace(Some(new));
            }
        }

        fn cut(&self) -> bool {
            self.faults.iter().any(|f| {
                matches!(f, Fault::Cut(s) if self.applied_at.get()
                    .is_some_and(|at| self.now.get() < at.saturating_add(*s)))
            })
        }

        fn body(&self, name: &str) -> Value {
            let file = self.file.borrow().clone();
            let shown = self.staged.borrow().clone().unwrap_or_else(|| file.clone());
            let country = self.country.borrow().clone();
            let moved = file != "36";
            match name {
                "uci.wireless" => json!({"values": {
                    "radio0": {".type": "wifi-device", ".anonymous": false, ".index": 0,
                        "channel": shown, "country": country},
                    "a": {".type": "wifi-iface", ".anonymous": false, ".index": 1,
                        "device": "radio0", "key": "a secret"},
                    "b": {".type": "wifi-iface", ".anonymous": false, ".index": 2,
                        "device": "radio0"},
                }}),
                "network.wireless.status" => {
                    let mut list = vec![json!({"ifname": "w0"})];
                    if !(moved && self.has(Fault::OneMissing)) {
                        list.push(json!({"ifname": "w1"}));
                    }
                    json!({"radio0": {"interfaces": list}, "radio1": {"disabled": true}})
                }
                _ => {
                    let channel = match file.parse::<u64>() {
                        Ok(_) if moved && self.has(Fault::WrongChannel) => 40,
                        Ok(n) => n,
                        Err(_) => 44,
                    };
                    let state = if moved && self.has(Fault::Silent) {
                        "DISABLED"
                    } else {
                        "ENABLED"
                    };
                    let cac = moved && self.has(Fault::RadarCheck);
                    json!({"status": state, "channel": channel, "dfs": {"cac_active": cac}})
                }
            }
        }
    }

    impl Fetcher for Device {
        fn fetch(&self, source: &Source) -> Fetched {
            self.tick();
            let name = source.name();
            let (outcome, body) = if self.cut() {
                let reason = "no route".to_string();
                (FetchOutcome::Failed { reason }, None)
            } else {
                (FetchOutcome::Ok, Some(self.body(&name)))
            };
            Fetched {
                record: FetchRecord {
                    source: name,
                    outcome,
                    sent_ms: None,
                    elapsed_ms: 0,
                },
                body,
            }
        }
    }

    impl Writer for Device {
        fn write(&self, call: &WriteCall) -> Result<(), WriteError> {
            self.tick();
            let lost = || Err(WriteError::Failed("timeout".to_string()));
            self.sent.borrow_mut().push(call.call().method);
            if self.cut() {
                return lost();
            }
            if self.has(Fault::Expired) && self.applied_at.get().is_some() {
                return Err(WriteError::Refused);
            }
            match call {
                WriteCall::SetChannel { channel, .. } => {
                    if self.has(Fault::SetRefused) {
                        return Err(WriteError::Refused);
                    }
                    self.staged.replace(Some(channel.to_string()));
                    Ok(())
                }
                WriteCall::Apply { timeout_s } => {
                    if self.has(Fault::ApplyRefused) {
                        return Err(WriteError::Refused);
                    }
                    if self.has(Fault::ApplyDropped) {
                        return lost();
                    }
                    let Some(new) = self.staged.take() else {
                        return Err(WriteError::NoData);
                    };
                    self.saved.replace(Some(self.file.replace(new)));
                    self.timer.set(Some(self.now.get() + timeout_s));
                    self.applied_at.set(Some(self.now.get()));
                    if self.has(Fault::ApplyLost) {
                        lost()
                    } else {
                        Ok(())
                    }
                }
                WriteCall::Confirm => {
                    if self.has(Fault::ConfirmDropped) {
                        return lost();
                    }
                    if self.timer.take().is_none() {
                        return Err(WriteError::NoData);
                    }
                    self.saved.replace(None);
                    if self.has(Fault::ConfirmLost) {
                        lost()
                    } else {
                        Ok(())
                    }
                }
                WriteCall::Rollback => {
                    if self.has(Fault::RollbackDropped) {
                        return lost();
                    }
                    if self.timer.get().is_none() {
                        return Err(WriteError::NoData);
                    }
                    self.restore();
                    Ok(())
                }
                WriteCall::Revert => {
                    if self.timer.get().is_some() {
                        return Err(WriteError::Refused);
                    }
                    self.staged.replace(None);
                    Ok(())
                }
            }
        }
    }

    impl Clock for Device {
        fn seconds(&self) -> u32 {
            self.now.get()
        }
        fn sleep(&self, time: Duration) {
            let s = u32::try_from(time.as_secs()).unwrap();
            self.now.set(self.now.get() + s);
        }
    }

    fn secrets() -> Fingerprinter {
        Fingerprinter::from_key([1; 32])
    }

    fn radio() -> RadioName {
        RadioName::parse("radio0").unwrap()
    }

    fn hash(device: &Device) -> String {
        let mut body = device.body("uci.wireless");
        secrets().protect(&mut body);
        config_hash(&uci::sections(&body).unwrap())
    }

    fn order(device: &Device) -> Order {
        Order {
            radio: radio(),
            from: Channel::Fixed(36),
            to: Channel::Fixed(149),
            config: Some(hash(device)),
        }
    }

    fn go(device: &Device, order: &Order) -> End {
        run(
            device,
            device,
            &secrets(),
            order,
            &mut || Ok(()),
            &mut || Ok(()),
        )
    }

    /// Runs the change, waits until nothing can happen any more, and gives the file.
    fn after(faults: &[Fault]) -> (End, String, Device) {
        let device = Device::new(faults);
        let end = go(&device, &order(&device));
        device.now.set(device.now.get() + 5000);
        device.tick();
        let file = device.file.borrow().clone();
        (end, file, device)
    }

    #[test]
    fn a_healthy_change_is_kept() {
        let (end, file, device) = after(&[]);
        assert_eq!((end, file.as_str()), (End::Kept, "149"));
        assert_eq!(*device.sent.borrow(), ["set", "apply", "confirm"]);
        // The radio was watched for some time before.
        assert!(device.applied_at.get() == Some(5));
    }

    #[test]
    fn each_fault_ends_in_the_old_config() {
        for (fault, part) in [
            (Fault::Silent, "not on air"),
            (Fault::WrongChannel, "on channel 40 and not on 149"),
            (Fault::OneMissing, "not every interface"),
            (Fault::RadarCheck, "not on air"),
            (Fault::Cut(60), ""),
            (Fault::Edited, "someone else changed"),
            (Fault::Cut(75), "no route"),
            (Fault::Cut(100), "no route"),
            (Fault::ApplyLost, "apply: timeout"),
            (Fault::ApplyDropped, "apply: timeout"),
            (Fault::ConfirmDropped, "confirm: timeout"),
        ] {
            let (end, file, device) = after(&[fault]);
            if fault == Fault::Cut(60) {
                // The network came back in time.
                assert_eq!((end, file.as_str()), (End::Kept, "149"));
                continue;
            }
            assert_eq!(file, "36", "{fault:?} {end:?}");
            let End::RolledBack(why) = end else {
                panic!("{fault:?}: {end:?}");
            };
            assert!(why.contains(part), "{fault:?}: {why}");
            let confirms = device
                .sent
                .borrow()
                .iter()
                .filter(|s| **s == "confirm")
                .count();
            assert_eq!(confirms, usize::from(fault == Fault::ConfirmDropped));
        }
    }

    #[test]
    fn a_lost_rollback_waits_for_the_timer() {
        let (end, file, device) = after(&[Fault::Silent, Fault::RollbackDropped]);
        assert!(matches!(end, End::RolledBack(_)), "{end:?}");
        assert_eq!(file, "36");
        assert!(device.sent.borrow().contains(&"rollback"));
        // Found at the first look, long before the timer ends.
        let (end, file, _) = after(&[Fault::Edited, Fault::RollbackDropped]);
        assert!(matches!(end, End::RolledBack(_)), "{end:?}");
        assert_eq!(file, "36");
    }

    #[test]
    fn what_cannot_be_known_stays_open() {
        for faults in [
            // Nothing restores the old config.
            &[Fault::Silent, Fault::Restart][..],
            &[Fault::Silent, Fault::OtherApply],
            &[Fault::Silent, Fault::Cut(4000)],
        ] {
            let (end, file, _) = after(faults);
            assert!(matches!(end, End::Open(_)), "{faults:?} {end:?}");
            let restored = file == "36";
            assert_eq!(restored, faults.contains(&Fault::Cut(4000)));
        }
        // The new config works, but it is not confirmed by us. A person must look.
        for fault in [Fault::Restart, Fault::ConfirmLost] {
            let (end, file, _) = after(&[fault]);
            let End::Open(why) = end else {
                panic!("{fault:?}: {end:?}");
            };
            assert!(why.contains("the device kept the new config"), "{why}");
            assert_eq!(file, "149");
        }
        let (end, file, _) = after(&[Fault::Expired]);
        assert_eq!(file, "36", "the timer needs no session");
        assert!(!matches!(end, End::Kept | End::NotStarted(_)), "{end:?}");
    }

    #[test]
    fn nothing_starts_on_a_wrong_base() {
        let not_started = |device: &Device, order: &Order, part: &str| {
            let End::NotStarted(why) = go(device, order) else {
                panic!("started: {part}");
            };
            assert!(why.contains(part), "{why}");
            assert!(!device.sent.borrow().contains(&"apply"), "{part}");
            assert_eq!(*device.file.borrow(), "36");
        };
        let device = Device::new(&[]);
        let good = order(&device);
        let mut wrong = good.clone();
        wrong.from = Channel::Fixed(40);
        not_started(
            &device,
            &wrong,
            "wireless.radio0.channel is not 40 any more",
        );
        wrong = good.clone();
        wrong.radio = RadioName::parse("radio9").unwrap();
        not_started(&device, &wrong, "any more");
        device.country.replace("FR".to_string());
        not_started(&device, &good, "edited after the proposal");

        // A radio that is silent already gives no way to check the change.
        let silent = Device::new(&[Fault::Silent]);
        silent.file.replace("40".to_string());
        let mut from = order(&silent);
        from.from = Channel::Fixed(40);
        let End::NotStarted(why) = go(&silent, &from) else {
            panic!("started");
        };
        assert!(why.contains("not on air"), "{why}");

        let refused = Device::new(&[Fault::SetRefused]);
        not_started(&refused, &good, "cannot be staged");
        let refused = Device::new(&[Fault::ApplyRefused]);
        let End::NotStarted(why) = go(&refused, &good) else {
            panic!("started");
        };
        assert!(why.contains("Another change"), "{why}");

        for (others, begin) in [(Err("ap-two is down"), Ok(())), (Ok(()), Err("disk full"))] {
            let device = Device::new(&[]);
            let mut others = || others.map_err(str::to_string);
            let mut begin = || begin.map_err(str::to_string);
            let end = run(&device, &device, &secrets(), &good, &mut others, &mut begin);
            assert!(matches!(end, End::NotStarted(_)), "{end:?}");
            assert!(!device.sent.borrow().contains(&"apply"));
        }
    }

    #[test]
    fn harm_to_another_device_rolls_back() {
        let device = Device::new(&[]);
        let asked = Cell::new(0);
        let mut others = || {
            asked.set(asked.get() + 1);
            if asked.get() == 1 {
                Ok(())
            } else {
                Err("ap-two is silent".to_string())
            }
        };
        let end = run(
            &device,
            &device,
            &secrets(),
            &order(&device),
            &mut others,
            &mut || Ok(()),
        );
        assert_eq!(end, End::RolledBack("ap-two is silent".to_string()));
        // Someone edits the config while the others are asked.
        let device = Device::new(&[]);
        let calls = Cell::new(0);
        let mut edits = || {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                device.country.replace("FR".to_string());
            }
            Ok(())
        };
        let end = run(
            &device,
            &device,
            &secrets(),
            &order(&device),
            &mut edits,
            &mut || Ok(()),
        );
        assert!(matches!(end, End::RolledBack(_)), "{end:?}");
        assert!(!device.sent.borrow().contains(&"confirm"));
        // A check that takes all the time is not a pass.
        let device = Device::new(&[]);
        let calls = Cell::new(0);
        let mut slow = || {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                device.now.set(device.now.get() + 75);
            }
            Ok(())
        };
        let end = run(
            &device,
            &device,
            &secrets(),
            &order(&device),
            &mut slow,
            &mut || Ok(()),
        );
        assert_eq!(end, End::RolledBack("the checks took too long".to_string()));
        assert_eq!(*device.file.borrow(), "36");
    }

    #[test]
    fn the_change_is_on_disk_before_it_is_applied() {
        let device = Device::new(&[]);
        let mut begin = || {
            assert_eq!(*device.sent.borrow(), ["set"]);
            Ok(())
        };
        let end = run(
            &device,
            &device,
            &secrets(),
            &order(&device),
            &mut || Ok(()),
            &mut begin,
        );
        assert_eq!(end, End::Kept);
    }

    #[test]
    fn undo_works_on_a_silent_radio_and_an_edited_config() {
        let device = Device::new(&[Fault::Silent]);
        device.file.replace("149".to_string());
        device.country.replace("FR".to_string());
        let undo = Order {
            radio: radio(),
            from: Channel::Fixed(149),
            to: Channel::Fixed(36),
            config: None,
        };
        assert_eq!(go(&device, &undo), End::Kept);
        assert_eq!(*device.file.borrow(), "36");
        // Back to `auto`: any channel is right.
        let device = Device::new(&[]);
        let auto = Order {
            from: Channel::Fixed(36),
            to: Channel::Auto,
            ..undo
        };
        assert_eq!(go(&device, &auto), End::Kept);
        assert_eq!(*device.file.borrow(), "auto");
    }

    #[test]
    fn timers_include_the_radar_check() {
        for (channel, want) in [
            (1, 90),
            (48, 90),
            (52, 180),
            (100, 180),
            (112, 180),
            (116, 780),
            (128, 780),
            (132, 180),
            (149, 90),
        ] {
            assert_eq!(timeout_s(Channel::Fixed(channel)), want, "{channel}");
        }
        assert_eq!(timeout_s(Channel::Auto), 780);
    }

    #[test]
    fn hashes_follow_the_config() {
        let device = Device::new(&[]);
        let sections = uci::sections(&device.body("uci.wireless")).unwrap();
        let same = config_hash_with(&sections, &radio(), Channel::Fixed(36));
        assert_eq!(same, config_hash(&sections));
        let moved = config_hash_with(&sections, &radio(), Channel::Fixed(149));
        assert_ne!(moved, same);
        device.file.replace("149".to_string());
        let after = uci::sections(&device.body("uci.wireless")).unwrap();
        assert_eq!(config_hash(&after), moved);
    }

    fn change(id: &str, state: State) -> Change {
        Change {
            schema: CHANGE_SCHEMA,
            id: id.to_string(),
            at_ms: T0,
            state,
            why: String::new(),
            device: "ap-one".to_string(),
            mac: Mac::parse("02:00:00:00:00:aa").unwrap(),
            radio: radio(),
            from: Channel::Fixed(36),
            to: Channel::Fixed(149),
            approved: "typed in a terminal".to_string(),
            evidence: Vec::new(),
            prediction: Some(format!("p-{id}")),
            undoes: None,
        }
    }

    #[test]
    fn one_change_at_a_time() {
        let mac = change("a", State::Kept).mac;
        let other_mac = Mac::parse("02:00:00:00:00:bb").unwrap();
        let other_radio = RadioName::parse("radio1").unwrap();
        let on = |state, undoes: Option<&str>| {
            blocked(&[change("a", state)], &[], &mac, &radio(), undoes)
        };
        for state in [State::Started, State::Open] {
            assert!(on(state, None).unwrap().contains("not settled"));
            // Also for another device: the whole site is one experiment.
            assert!(blocked(&[change("a", state)], &[], &other_mac, &radio(), None).is_some());
            assert_eq!(on(state, Some("a")), None);
            assert!(on(state, Some("b")).is_some());
        }
        for state in [
            State::NotApplied,
            State::Kept,
            State::Undone,
            State::Cleared,
        ] {
            assert_eq!(on(state, None), None, "{state:?}");
        }
        assert!(on(State::RolledBack, None).unwrap().contains("--clear a"));
        assert_eq!(on(State::RolledBack, Some("b")), None);
        let failed = [change("a", State::RolledBack)];
        assert_eq!(blocked(&failed, &[], &other_mac, &radio(), None), None);
        assert_eq!(blocked(&failed, &[], &mac, &other_radio, None), None);

        let waiting = ["p-a".to_string()];
        let kept = [change("a", State::Kept)];
        let why = blocked(&kept, &waiting, &other_mac, &other_radio, None).unwrap();
        assert!(why.contains("p-a is not graded yet"), "{why}");
        assert_eq!(blocked(&kept, &waiting, &mac, &radio(), Some("a")), None);
        for state in [
            State::Undone,
            State::NotApplied,
            State::RolledBack,
            State::Cleared,
        ] {
            let over = [change("a", state)];
            assert_eq!(blocked(&over, &waiting, &other_mac, &radio(), None), None);
        }
        // A prediction that a person made for a change of their own.
        assert!(blocked(&[], &waiting, &mac, &radio(), None).is_some());
    }

    #[test]
    fn an_interrupted_change_is_settled_from_the_device() {
        let later = T0 + 101_000;
        let c = change("a", State::Started);
        let look = |device: &Device, now| resolved(&c, now, device, &secrets()).0;
        let old = Device::new(&[]);
        assert_eq!(look(&old, later), State::RolledBack);
        // The timer can still run.
        assert_eq!(look(&old, T0 + 99_999), State::Open);
        assert_eq!(look(&old, T0 + 100_000), State::RolledBack);
        let moved = |faults: &[Fault]| {
            let device = Device::new(faults);
            device.file.replace("149".to_string());
            device
        };
        assert_eq!(look(&moved(&[]), later), State::Kept);
        for fault in [Fault::Silent, Fault::WrongChannel] {
            assert_eq!(look(&moved(&[fault]), later), State::Open, "{fault:?}");
        }
        let strange = Device::new(&[]);
        strange.file.replace("44".to_string());
        assert_eq!(look(&strange, later), State::Open);
        let gone = Device::new(&[Fault::Cut(1000)]);
        gone.applied_at.set(Some(0));
        assert_eq!(look(&gone, later), State::Open);
    }

    #[test]
    fn the_health_of_a_whole_device() {
        assert_eq!(all_on_air(&Device::new(&[])), Ok(()));
        let silent = Device::new(&[Fault::Silent]);
        silent.file.replace("149".to_string());
        assert!(all_on_air(&silent).unwrap_err().contains("radio0: w0"));
    }

    #[test]
    fn only_these_calls_can_be_written() {
        let calls = [
            WriteCall::SetChannel {
                radio: radio(),
                channel: Channel::Fixed(149),
            },
            WriteCall::Apply { timeout_s: 90 },
            WriteCall::Confirm,
            WriteCall::Rollback,
            WriteCall::Revert,
        ];
        let mut methods: Vec<&str> = calls.iter().map(|c| c.call().method).collect();
        methods.sort_unstable();
        let acl = action::acl();
        let write = &acl["wrtscope-apply"]["write"];
        assert_eq!(write["ubus"], json!({"uci": methods}));
        assert_eq!(write["uci"], json!(["wireless"]));
        assert_eq!(
            calls[0].call().args,
            json!({"config": "wireless", "section": "radio0", "values": {"channel": "149"}})
        );
        assert_eq!(
            calls[1].call().args,
            json!({"rollback": true, "timeout": 90})
        );
        for bad in [
            "",
            "radio 0",
            "@wifi-device[0]",
            "../x",
            "r.channel",
            &"r".repeat(33),
        ] {
            assert_eq!(RadioName::parse(bad), None, "{bad}");
            assert!(serde_json::from_value::<RadioName>(json!(bad)).is_err());
        }
        for bad in ["", "0", "036", "+36", "-1", "234", "36 ", "Auto"] {
            assert_eq!(Channel::parse(bad), None, "{bad}");
        }
        assert_eq!(Channel::parse("auto"), Some(Channel::Auto));
        assert_eq!(Channel::parse("233"), Some(Channel::Fixed(233)));
    }

    #[test]
    fn the_store_keeps_the_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::create(dir.path(), &Site::parse("home").unwrap()).unwrap();
        let add = |c: &Change| store.append_change(c, |_, _| None).unwrap();
        assert_eq!(add(&change("a", State::Started)), Ok(()));
        assert_eq!(add(&change("b", State::Kept)), Ok(()));
        assert_eq!(add(&change("a", State::Open)), Ok(()));
        let refused = store.append_change(&change("c", State::Started), |lines, bad| {
            assert_eq!((lines.len(), bad), (3, 0));
            Some("no".to_string())
        });
        assert_eq!(refused.unwrap(), Err("no".to_string()));
        let (lines, _) = store.changes().unwrap();
        let now = current(lines);
        assert_eq!(now, [change("a", State::Open), change("b", State::Kept)]);
    }
}
