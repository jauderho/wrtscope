//! The sequence of one change, against a fake device that acts as rpcd 25.12.7 was seen to act.
//! Each fault must end in the old config, in the new one after all checks, or in `Open`.

#[cfg(test)]
mod t {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    use serde_json::{Value, json};
    use wrtscope::action::{
        self, Channel, HtMode, OldRates, Power, RadioName, Refuse, Setting, WriteCall,
    };
    use wrtscope::apply::{
        CHANGE_SCHEMA, Change, Clock, End, Order, State, WriteError, Writer, all_on_air, blocked,
        current, resolved, run, timeout_s, timer_s,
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
        /// After a change, the radio is this many MHz wide, and not as the file says.
        Width(u64),
        /// After a change, hostapd reports a class that wrtscope does not know.
        OddClass,
        /// After a change, hostapd reports no class.
        NoClass,
        /// After a change, the radio sends with this many dBm, and not as the file says.
        Power(i64),
        /// After a change, iwinfo tells no power.
        NoPower,
        /// After a change, netifd still tells the old limit for weak clients.
        OldLimit,
        /// After a change, netifd still tells the old `legacy_rates`.
        SameRates,
        /// netifd tells the limit for weak clients as a text.
        TextLimit,
    }

    /// The power of a radio with no `txpower` in the file.
    const DEFAULT_DBM: i64 = 23;

    struct Device {
        now: Cell<u32>,
        faults: Vec<Fault>,
        /// The channel in the file.
        file: RefCell<String>,
        /// The htmode in the file.
        htmode: RefCell<String>,
        /// Whether hostapd reports `op_class`.
        classes: bool,
        /// The htmode on air, when it is not the one in the file.
        on_air: Option<&'static str>,
        country: RefCell<String>,
        /// The txpower in the file. Empty when the option is not set.
        txpower: RefCell<String>,
        /// The txpower at the start. Another one in the file is a change.
        start_power: &'static str,
        /// The limit for weak clients in the file. Empty when the option is not set.
        refuse: RefCell<String>,
        /// The limit at the start. Another one in the file is a change.
        start_refuse: &'static str,
        /// The `legacy_rates` in the file. Empty when the option is not set.
        rates: RefCell<String>,
        /// The `legacy_rates` at the start. Another one in the file is a change.
        start_rates: &'static str,
        /// What iwinfo tells before a change, when it is not what the file says.
        power_before: Option<Option<i64>>,
        staged: RefCell<Option<Staged>>,
        saved: RefCell<Option<Staged>>,
        /// The values of each `set`.
        sets: RefCell<Vec<Value>>,
        timer: Cell<Option<u32>>,
        applied_at: Cell<Option<u32>>,
        sent: RefCell<Vec<&'static str>>,
    }

    /// Channel, htmode, txpower, the limit for weak clients and `legacy_rates`.
    type Staged = (String, String, String, String, String);

    impl Device {
        fn new(faults: &[Fault]) -> Self {
            Self {
                now: Cell::new(5),
                faults: faults.to_vec(),
                file: RefCell::new("36".to_string()),
                htmode: RefCell::new("HE80".to_string()),
                classes: false,
                on_air: None,
                country: RefCell::new("DE".to_string()),
                txpower: RefCell::new(String::new()),
                start_power: "",
                refuse: RefCell::new(String::new()),
                start_refuse: "",
                rates: RefCell::new(String::new()),
                start_rates: "",
                power_before: None,
                staged: RefCell::new(None),
                saved: RefCell::new(None),
                timer: Cell::new(None),
                applied_at: Cell::new(None),
                sets: RefCell::new(Vec::new()),
                sent: RefCell::new(Vec::new()),
            }
        }

        /// Its hostapd reports `op_class`, so a change of the width can be checked.
        fn wide(faults: &[Fault]) -> Self {
            Self {
                classes: true,
                ..Self::new(faults)
            }
        }

        /// A device that starts with `txpower` in the file.
        fn powered(txpower: &'static str, faults: &[Fault]) -> Self {
            Self {
                txpower: RefCell::new(txpower.to_string()),
                start_power: txpower,
                ..Self::new(faults)
            }
        }

        /// A device that starts with a limit for weak clients in the file.
        fn refusing(refuse: &'static str, faults: &[Fault]) -> Self {
            Self {
                refuse: RefCell::new(refuse.to_string()),
                start_refuse: refuse,
                ..Self::new(faults)
            }
        }

        /// A device that starts with `legacy_rates` in the file.
        fn rated(rates: &'static str, faults: &[Fault]) -> Self {
            Self {
                rates: RefCell::new(rates.to_string()),
                start_rates: rates,
                ..Self::new(faults)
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
                let new = self.swap(old);
                self.staged.replace(Some(new));
            }
        }

        /// Puts the values in the file, and gives the ones before.
        fn swap(&self, (channel, htmode, txpower, refuse, rates): Staged) -> Staged {
            (
                self.file.replace(channel),
                self.htmode.replace(htmode),
                self.txpower.replace(txpower),
                self.refuse.replace(refuse),
                self.rates.replace(rates),
            )
        }

        /// What the session of the write login reads: the staged values, else the file.
        fn shown(&self) -> Staged {
            let file = || {
                (
                    self.file.borrow().clone(),
                    self.htmode.borrow().clone(),
                    self.txpower.borrow().clone(),
                    self.refuse.borrow().clone(),
                    self.rates.borrow().clone(),
                )
            };
            self.staged.borrow().clone().unwrap_or_else(file)
        }

        fn cut(&self) -> bool {
            self.faults.iter().any(|f| {
                matches!(f, Fault::Cut(s) if self.applied_at.get()
                    .is_some_and(|at| self.now.get() < at.saturating_add(*s)))
            })
        }

        fn body(&self, name: &str) -> Value {
            let file = self.file.borrow().clone();
            let (shown, shown_mode, shown_power, shown_refuse, shown_rates) = self.shown();
            let htmode = self.htmode.borrow().clone();
            let country = self.country.borrow().clone();
            let txpower = self.txpower.borrow().clone();
            let refuse = self.refuse.borrow().clone();
            let moved = file != "36"
                || htmode != "HE80"
                || txpower != self.start_power
                || refuse != self.start_refuse
                || *self.rates.borrow() != self.start_rates;
            match name {
                "uci.wireless" => {
                    let mut out = json!({"values": {
                        "radio0": {".type": "wifi-device", ".anonymous": false, ".index": 0,
                            "channel": shown, "htmode": shown_mode, "country": country},
                        "a": {".type": "wifi-iface", ".anonymous": false, ".index": 1,
                            "device": "radio0", "key": "a secret"},
                        "b": {".type": "wifi-iface", ".anonymous": false, ".index": 2,
                            "device": "radio0"},
                    }});
                    if !shown_power.is_empty() {
                        out["values"]["radio0"]["txpower"] = json!(shown_power);
                    }
                    if !shown_refuse.is_empty() {
                        out["values"]["radio0"]["rssi_reject_assoc_rssi"] = json!(shown_refuse);
                    }
                    if !shown_rates.is_empty() {
                        out["values"]["radio0"]["legacy_rates"] = json!(shown_rates);
                    }
                    out
                }
                "iwinfo.info:w0" | "iwinfo.info:w1" => {
                    let set = txpower.parse().unwrap_or(DEFAULT_DBM);
                    let mut now = Some(set);
                    if let Some(before) = self.power_before
                        && !moved
                    {
                        now = before;
                    }
                    for fault in &self.faults {
                        match fault {
                            Fault::Power(dbm) if moved => now = Some(*dbm),
                            Fault::NoPower if moved => now = None,
                            _ => {}
                        }
                    }
                    now.map_or_else(|| json!({}), |dbm| json!({"txpower": dbm}))
                }
                "network.wireless.status" => {
                    let mut list = vec![json!({"ifname": "w0"})];
                    if !(moved && self.has(Fault::OneMissing)) {
                        list.push(json!({"ifname": "w1"}));
                    }
                    let mut config = json!({});
                    let limit = if moved && self.has(Fault::OldLimit) {
                        self.start_refuse
                    } else {
                        &refuse
                    };
                    if !limit.is_empty() {
                        config["rssi_reject_assoc_rssi"] = if self.has(Fault::TextLimit) {
                            json!(limit)
                        } else {
                            json!(limit.parse::<i64>().unwrap())
                        };
                    }
                    let rates = self.rates.borrow().clone();
                    let rates = if self.has(Fault::SameRates) {
                        self.start_rates
                    } else {
                        &rates
                    };
                    if !rates.is_empty() {
                        config["legacy_rates"] = json!(rates == "1");
                    }
                    json!({
                        "radio0": {"interfaces": list, "config": config},
                        "radio1": {"disabled": true},
                    })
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
                    let mut out =
                        json!({"status": state, "channel": channel, "dfs": {"cac_active": cac}});
                    if self.classes {
                        let mode = self.on_air.unwrap_or(&htmode);
                        let mut width = HtMode::parse(mode).unwrap().width();
                        for fault in &self.faults {
                            if let Fault::Width(on_air) = fault
                                && moved
                            {
                                width = *on_air;
                            }
                        }
                        let class = match width {
                            _ if moved && self.has(Fault::OddClass) => 200,
                            20 => 115,
                            40 => 116,
                            80 => 128,
                            _ => 129,
                        };
                        if !(moved && self.has(Fault::NoClass)) {
                            out["op_class"] = json!(class);
                        }
                    }
                    out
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
            } else if self.has(Fault::Expired) && self.applied_at.get().is_some() {
                // rpcd refuses reads too (Measured).
                (FetchOutcome::Denied, None)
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
                WriteCall::Set { value, .. } => {
                    if self.has(Fault::SetRefused) {
                        return Err(WriteError::Refused);
                    }
                    self.sets
                        .borrow_mut()
                        .push(call.call().args["values"].clone());
                    let (mut channel, mut htmode, mut txpower, mut refuse, mut rates) =
                        self.shown();
                    match value {
                        Setting::Channel(to) => channel = to.to_string(),
                        Setting::Width(to) => htmode = to.to_string(),
                        // As `uci.set`: an empty value deletes the option.
                        Setting::Power(_) => txpower = value.uci_text(),
                        Setting::Refuse(_) => refuse = value.uci_text(),
                        Setting::OldRates(_) => rates = value.uci_text(),
                    }
                    self.staged
                        .replace(Some((channel, htmode, txpower, refuse, rates)));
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
                    self.saved.replace(Some(self.swap(new)));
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
            from: Channel::Fixed(36).into(),
            to: Channel::Fixed(149).into(),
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
            &mut |_| Ok(()),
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
        let ended = "the login ended, as after a restart";
        assert!(
            matches!(&end, End::Open(why) if why.contains(ended)),
            "{end:?}"
        );
        // A restart of the device or of rpcd ends the login and the timer.
        let (end, file, _) = after(&[Fault::Expired, Fault::Restart]);
        assert_eq!(file, "149");
        assert!(
            matches!(&end, End::Open(why) if why.contains(ended) && why.contains("no rollback")),
            "{end:?}"
        );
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
        wrong.from = Channel::Fixed(40).into();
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
        from.from = Channel::Fixed(40).into();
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
            let mut begin = |_| begin.map_err(str::to_string);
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
            &mut |_| Ok(()),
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
            &mut |_| Ok(()),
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
            &mut |_| Ok(()),
        );
        assert_eq!(end, End::RolledBack("the checks took too long".to_string()));
        assert_eq!(*device.file.borrow(), "36");
    }

    #[test]
    fn the_change_is_on_disk_before_it_is_applied() {
        let device = Device::new(&[]);
        let mut begin = |timer_s| {
            assert_eq!(timer_s, 90);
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
            from: Channel::Fixed(149).into(),
            to: Channel::Fixed(36).into(),
            config: None,
        };
        assert_eq!(go(&device, &undo), End::Kept);
        assert_eq!(*device.file.borrow(), "36");
        // Back to `auto`: any channel is right.
        let device = Device::new(&[]);
        let auto = Order {
            from: Channel::Fixed(36).into(),
            to: Channel::Auto.into(),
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
            assert_eq!(timeout_s(Channel::Fixed(channel), 80), want, "{channel}");
        }
        assert_eq!(timeout_s(Channel::Auto, 80), 780);
        for (channel, want) in [
            (1, 90),
            (14, 90),
            (36, 180),
            (48, 180),
            (64, 180),
            (100, 780),
            (112, 780),
            (128, 780),
            (132, 780),
            (149, 90),
            (165, 90),
        ] {
            assert_eq!(timeout_s(Channel::Fixed(channel), 160), want, "{channel}");
        }
        assert_eq!(timeout_s(Channel::Auto, 160), 780);
    }

    #[test]
    fn the_timer_takes_the_other_value_from_the_config() {
        let sections = |options: Value| {
            let mut radio = json!({".type": "wifi-device", ".anonymous": false, ".index": 0});
            for (name, value) in options.as_object().unwrap() {
                radio[name] = value.clone();
            }
            uci::sections(&json!({"values": {"radio0": radio}})).unwrap()
        };
        let timer = |options, to: Setting| timer_s(&sections(options), &radio(), &to);
        let channel = Setting::from(Channel::Fixed(36));
        assert_eq!(timer(json!({"htmode": "HE80"}), channel), 90);
        assert_eq!(timer(json!({"htmode": "HE160"}), channel), 180);
        // A width that is not known counts as 160 MHz.
        assert_eq!(timer(json!({}), channel), 180);
        assert_eq!(timer(json!({"htmode": "WIDE"}), channel), 180);
        let to = |mode| Setting::from(HtMode::parse(mode).unwrap());
        assert_eq!(timer(json!({"channel": "36"}), to("HE80")), 90);
        assert_eq!(timer(json!({"channel": "36"}), to("HE160")), 180);
        assert_eq!(timer(json!({"channel": "116"}), to("HE40")), 780);
        assert_eq!(timer(json!({}), to("HE20")), 780);
    }

    #[test]
    fn hashes_follow_the_config() {
        let device = Device::new(&[]);
        let sections = uci::sections(&device.body("uci.wireless")).unwrap();
        let same = config_hash_with(&sections, &radio(), &Channel::Fixed(36).into());
        assert_eq!(same, config_hash(&sections));
        let moved = config_hash_with(&sections, &radio(), &Channel::Fixed(149).into());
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
            from: Channel::Fixed(36).into(),
            to: Channel::Fixed(149).into(),
            approved: "typed in a terminal".to_string(),
            evidence: Vec::new(),
            prediction: Some(format!("p-{id}")),
            undoes: None,
            timer_s: Some(90),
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
            WriteCall::Set {
                radio: radio(),
                value: Channel::Fixed(149).into(),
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
        let read = &acl["wrtscope-apply"]["read"];
        assert_eq!(read["ubus"]["iwinfo"], json!(["info"]));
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

    // --- The width ---

    fn mode(text: &str) -> Setting {
        HtMode::parse(text).unwrap().into()
    }

    fn narrower(device: &Device) -> Order {
        Order {
            from: mode("HE80"),
            to: mode("HE40"),
            ..order(device)
        }
    }

    #[test]
    fn a_healthy_width_change_is_kept() {
        let device = Device::wide(&[]);
        assert_eq!(go(&device, &narrower(&device)), End::Kept);
        assert_eq!(*device.htmode.borrow(), "HE40");
        assert_eq!(*device.file.borrow(), "36");
        assert_eq!(*device.sent.borrow(), ["set", "apply", "confirm"]);
        assert_eq!(*device.sets.borrow(), [json!({"htmode": "HE40"})]);
    }

    #[test]
    fn each_fault_of_a_width_change_ends_in_the_old_config() {
        for (device, part) in [
            (
                Device::wide(&[Fault::Width(80)]),
                "the radio is 80 MHz wide and not 40",
            ),
            (Device::wide(&[Fault::Width(20)]), "20 MHz wide and not 40"),
            (Device::wide(&[Fault::NoClass]), "the width is not known"),
            (Device::wide(&[Fault::OddClass]), "the width is not known"),
            (
                Device::wide(&[Fault::WrongChannel]),
                "on channel 40 and not on 36",
            ),
            (Device::wide(&[Fault::Silent]), "not on air"),
            (Device::wide(&[Fault::Edited]), "someone else changed"),
        ] {
            let end = go(&device, &narrower(&device));
            device.now.set(device.now.get() + 5000);
            device.tick();
            let End::RolledBack(why) = end else {
                panic!("{part}: {end:?}");
            };
            assert!(why.contains(part), "{part}: {why}");
            assert_eq!(*device.htmode.borrow(), "HE80", "{part}");
            assert_eq!(*device.file.borrow(), "36", "{part}");
            assert!(!device.sent.borrow().contains(&"confirm"), "{part}");
        }
        // Without the width before, nothing is staged.
        for (mut device, why) in [
            (Device::new(&[]), "the width is not known"),
            (Device::wide(&[]), "the radio is 40 MHz wide and not 80"),
        ] {
            let order = narrower(&device);
            device.on_air = device.classes.then_some("HE40");
            assert_eq!(go(&device, &order), End::NotStarted(why.to_string()));
            assert!(device.sent.borrow().is_empty(), "{why}");
        }
        // The value of the proposal is not there any more.
        let device = Device::wide(&[]);
        let order = narrower(&device);
        device.htmode.replace("HE20".to_string());
        let why = "wireless.radio0.htmode is not HE80 any more".to_string();
        assert_eq!(go(&device, &order), End::NotStarted(why));
    }

    #[test]
    fn undo_of_a_width_accepts_a_smaller_one_on_air() {
        let undo = |faults: &[Fault], from: &str, to: &str| {
            let device = Device::wide(faults);
            device.htmode.replace(from.to_string());
            let order = Order {
                radio: radio(),
                from: mode(from),
                to: mode(to),
                config: None,
            };
            let end = go(&device, &order);
            let htmode = device.htmode.borrow().clone();
            (end, htmode)
        };
        let kept = (End::Kept, "HE160".to_string());
        assert_eq!(undo(&[], "HE40", "HE160"), kept);
        // hostapd falls back to 20 MHz, and can then use another channel.
        for faults in [
            &[Fault::Width(20)][..],
            &[Fault::Width(20), Fault::WrongChannel],
        ] {
            assert_eq!(undo(faults, "HE40", "HE160"), kept, "{faults:?}");
        }
        let (end, htmode) = undo(&[Fault::Width(160)], "HE80", "HE40");
        let why = "the radio is 160 MHz wide and not 40".to_string();
        assert_eq!(end, End::RolledBack(why));
        assert_eq!(htmode, "HE80");
        // The old text comes back exactly.
        assert_eq!(undo(&[], "HT20", "HT40+"), (End::Kept, "HT40+".to_string()));
    }

    #[test]
    fn an_interrupted_width_change_is_settled_from_the_device() {
        let c = Change {
            from: mode("HE80"),
            to: mode("HE40"),
            ..change("a", State::Started)
        };
        let look = |c: &Change, device: &Device, now| resolved(c, now, device, &secrets()).0;
        let moved = |faults: &[Fault], htmode: &str| {
            let device = Device::wide(faults);
            device.htmode.replace(htmode.to_string());
            device
        };
        let later = T0 + 100_000;
        assert_eq!(look(&c, &moved(&[], "HE80"), later), State::RolledBack);
        assert_eq!(look(&c, &moved(&[], "HE40"), later), State::Kept);
        assert_eq!(look(&c, &moved(&[], "HE40"), later - 1), State::Open);
        assert_eq!(look(&c, &moved(&[], "HE20"), later), State::Open);
        for fault in [
            Fault::Silent,
            Fault::WrongChannel,
            Fault::Width(80),
            Fault::Width(20),
            Fault::OddClass,
        ] {
            let device = moved(&[fault], "HE40");
            assert_eq!(look(&c, &device, later), State::Open, "{fault:?}");
        }
        let undo = Change {
            undoes: Some("b".to_string()),
            ..c.clone()
        };
        let narrow = moved(&[Fault::Width(20)], "HE40");
        assert_eq!(look(&undo, &narrow, later), State::Kept);
        let broad = moved(&[Fault::Width(80)], "HE40");
        assert_eq!(look(&undo, &broad, later), State::Open);
    }

    /// The config of the moment has no influence on how long `resolved` waits.
    #[test]
    fn the_recorded_timer_counts() {
        let c = Change {
            timer_s: Some(780),
            ..change("a", State::Started)
        };
        let look = |c: &Change, device: &Device, now| resolved(c, now, device, &secrets()).0;
        for (channel, htmode) in [("36", "HE20"), ("1", "HE80"), ("149", "HE160")] {
            let device = Device::new(&[]);
            device.file.replace(channel.to_string());
            device.htmode.replace(htmode.to_string());
            assert_eq!(look(&c, &device, T0 + 789_999), State::Open, "{channel}");
        }
        let old = Device::new(&[]);
        assert_eq!(look(&c, &old, T0 + 790_000), State::RolledBack);
        // A line of an older version has no timer.
        let c = Change { timer_s: None, ..c };
        assert_eq!(look(&c, &old, T0 + 789_999), State::Open);
        assert_eq!(look(&c, &old, T0 + 790_000), State::RolledBack);
    }

    #[test]
    fn htmodes() {
        for (text, width, narrower) in [
            ("HT20", 20, None),
            ("HT40", 40, Some("HT20")),
            ("HT40+", 40, Some("HT20")),
            ("HT40-", 40, Some("HT20")),
            ("VHT20", 20, None),
            ("VHT40", 40, Some("VHT20")),
            ("VHT80", 80, Some("VHT40")),
            ("VHT160", 160, Some("VHT80")),
            ("HE20", 20, None),
            ("HE40", 40, Some("HE20")),
            ("HE80", 80, Some("HE40")),
            ("HE160", 160, Some("HE80")),
            ("EHT20", 20, None),
            ("EHT40", 40, Some("EHT20")),
            ("EHT80", 80, Some("EHT40")),
            ("EHT160", 160, Some("EHT80")),
        ] {
            let mode = HtMode::parse(text).unwrap();
            assert_eq!(mode.to_string(), text);
            assert_eq!(mode.width(), width, "{text}");
            let step = mode.narrower().map(|m| m.to_string());
            assert_eq!(step.as_deref(), narrower, "{text}");
            assert_eq!(serde_json::to_value(mode).unwrap(), json!(text));
        }
        for bad in [
            "", "HE320", "EHT320", "VHT80+80", "HT80", "HT160", "HE40+", "he80", "HE80 ", "NOHT",
        ] {
            assert_eq!(HtMode::parse(bad), None, "{bad}");
            assert!(serde_json::from_value::<HtMode>(json!(bad)).is_err());
        }
    }

    #[test]
    fn written_changes_keep_their_form() {
        // A line as wrtscope wrote it when only the channel could change.
        let line = r#"{"schema":1,"id":"a","at_ms":1768046400000,"state":"kept","why":"","device":"ap-one","mac":"02:00:00:00:00:aa","radio":"radio0","from":"auto","to":{"fixed":36},"approved":"typed in a terminal","evidence":[],"prediction":"p-a","undoes":null}"#;
        let old = Change {
            from: Channel::Auto.into(),
            to: Channel::Fixed(36).into(),
            timer_s: None,
            ..change("a", State::Kept)
        };
        assert_eq!(serde_json::from_str::<Change>(line).unwrap(), old);
        assert_eq!(serde_json::to_string(&old).unwrap(), line);
        let width: Setting = serde_json::from_value(json!("HE80")).unwrap();
        assert_eq!(width, mode("HE80"));
        assert_eq!(serde_json::to_value(width).unwrap(), json!("HE80"));
        assert!(serde_json::from_value::<Setting>(json!("HE320")).is_err());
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

    // --- The power ---

    fn dbm(n: u8) -> Setting {
        Power::Dbm(n).into()
    }

    fn less(device: &Device) -> Order {
        Order {
            from: Power::Unset.into(),
            to: dbm(20),
            ..order(device)
        }
    }

    /// Runs the order, waits until nothing can happen any more, and gives the power in the file.
    fn settled(device: &Device, order: &Order) -> (End, String) {
        let end = go(device, order);
        device.now.set(device.now.get() + 5000);
        device.tick();
        let txpower = device.txpower.borrow().clone();
        (end, txpower)
    }

    #[test]
    fn a_healthy_power_change_is_kept() {
        let device = Device::new(&[]);
        assert_eq!(
            settled(&device, &less(&device)),
            (End::Kept, "20".to_string())
        );
        assert_eq!(*device.sent.borrow(), ["set", "apply", "confirm"]);
        assert_eq!(*device.sets.borrow(), [json!({"txpower": "20"})]);
        // A driver can round down, to 3 dB below.
        for on_air in [17, 20] {
            let device = Device::new(&[Fault::Power(on_air)]);
            assert_eq!(settled(&device, &less(&device)).0, End::Kept, "{on_air}");
        }
    }

    #[test]
    fn each_fault_of_a_power_change_ends_in_the_old_config() {
        for (fault, part) in [
            (Fault::Power(23), "the radio sends with 23 dBm and not 20"),
            (Fault::Power(21), "the radio sends with 21 dBm and not 20"),
            (Fault::Power(16), "the radio sends with 16 dBm and not 20"),
            (Fault::NoPower, "the power on air is not known"),
            (Fault::Power(0), "the power on air is not known"),
            (Fault::WrongChannel, "on channel 40 and not on 36"),
            (Fault::Silent, "not on air"),
            (Fault::Edited, "someone else changed"),
        ] {
            let device = Device::new(&[fault]);
            let (end, txpower) = settled(&device, &less(&device));
            let End::RolledBack(why) = end else {
                panic!("{fault:?}: {end:?}");
            };
            assert!(why.contains(part), "{fault:?}: {why}");
            assert_eq!(txpower, "", "{fault:?}");
            assert!(!device.sent.borrow().contains(&"confirm"), "{fault:?}");
        }
        // Nothing is staged when less power cannot be checked, or is not less.
        for (before, why) in [
            (None, "the power on air is not known"),
            (
                Some(20),
                "the radio sends with 20 dBm, which is not above 20",
            ),
            (
                Some(14),
                "the radio sends with 14 dBm, which is not above 20",
            ),
        ] {
            let mut device = Device::new(&[]);
            device.power_before = Some(before);
            let end = go(&device, &less(&device));
            assert_eq!(end, End::NotStarted(why.to_string()));
            assert!(device.sent.borrow().is_empty(), "{why}");
        }
        // The value of the proposal is not there any more.
        let device = Device::new(&[]);
        let order = less(&device);
        device.txpower.replace("17".to_string());
        let why = "wireless.radio0.txpower is set now".to_string();
        assert_eq!(go(&device, &order), End::NotStarted(why));
        let order = Order {
            from: dbm(23),
            ..order
        };
        let why = "wireless.radio0.txpower is not 23 dBm any more".to_string();
        assert_eq!(go(&device, &order), End::NotStarted(why));
    }

    #[test]
    fn undo_of_a_power_can_remove_the_option() {
        let device = Device::powered("20", &[Fault::NoPower]);
        let undo = Order {
            radio: radio(),
            from: dbm(20),
            to: Power::Unset.into(),
            config: None,
        };
        assert_eq!(settled(&device, &undo), (End::Kept, String::new()));
        assert_eq!(*device.sets.borrow(), [json!({"txpower": ""})]);
        let body = device.body("uci.wireless");
        assert!(body["values"]["radio0"].get("txpower").is_none(), "{body}");
    }

    #[test]
    fn an_interrupted_power_change_is_settled_from_the_device() {
        let c = Change {
            from: Power::Unset.into(),
            to: dbm(20),
            ..change("a", State::Started)
        };
        let later = T0 + 100_000;
        let look = |c: &Change, device: &Device| resolved(c, later, device, &secrets()).0;
        let moved = |txpower: &str, faults: &[Fault]| {
            let device = Device::new(faults);
            device.txpower.replace(txpower.to_string());
            device
        };
        assert_eq!(look(&c, &moved("", &[])), State::RolledBack);
        assert_eq!(look(&c, &moved("20", &[])), State::Kept);
        assert_eq!(look(&c, &moved("17", &[])), State::Open);
        for fault in [Fault::Power(23), Fault::NoPower, Fault::WrongChannel] {
            assert_eq!(look(&c, &moved("20", &[fault])), State::Open, "{fault:?}");
        }
        let undo = Change {
            from: dbm(20),
            to: Power::Unset.into(),
            undoes: Some("b".to_string()),
            ..c
        };
        let restored = Device::powered("20", &[Fault::NoPower]);
        restored.txpower.replace(String::new());
        assert_eq!(look(&undo, &restored), State::Kept);
        assert_eq!(look(&undo, &Device::powered("20", &[])), State::RolledBack);
        assert_eq!(look(&undo, &moved("17", &[])), State::Open);
    }

    #[test]
    fn hashes_and_texts_of_a_power() {
        let without = Device::new(&[]);
        let sections = |device: &Device| uci::sections(&device.body("uci.wireless")).unwrap();
        let with = Device::powered("20", &[]);
        assert_eq!(
            config_hash_with(&sections(&without), &radio(), &dbm(20)),
            config_hash(&sections(&with))
        );
        assert_eq!(
            config_hash_with(&sections(&with), &radio(), &Power::Unset.into()),
            config_hash(&sections(&without))
        );
        for (text, want) in [("0", 0), ("9", 9), ("20", 20), ("40", 40)] {
            assert_eq!(Power::parse(text), Some(Power::Dbm(want)), "{text}");
        }
        for bad in [
            "", "41", "+20", "-1", "020", "00", "20 ", "20dBm", "auto", "256",
        ] {
            assert_eq!(Power::parse(bad), None, "{bad}");
        }
        assert_eq!(dbm(20).to_string(), "20 dBm");
        assert_eq!(Setting::from(Power::Unset).to_string(), "not set");
        // Each kind keeps its JSON, and comes back as the same kind.
        for (setting, form) in [
            (Setting::from(Channel::Auto), json!("auto")),
            (Channel::Fixed(36).into(), json!({"fixed": 36})),
            (mode("HE80"), json!("HE80")),
            (Power::Unset.into(), json!("unset")),
            (dbm(20), json!({"dbm": 20})),
        ] {
            assert_eq!(serde_json::to_value(setting).unwrap(), form);
            assert_eq!(serde_json::from_value::<Setting>(form).unwrap(), setting);
        }
    }

    #[test]
    fn the_timer_of_a_power_change() {
        let sections = |channel: &str, htmode: &str| {
            let device = Device::new(&[]);
            device.file.replace(channel.to_string());
            device.htmode.replace(htmode.to_string());
            uci::sections(&device.body("uci.wireless")).unwrap()
        };
        for (channel, htmode, want) in [
            ("36", "HE80", 90),
            ("36", "HE160", 180),
            ("116", "HE80", 780),
            ("auto", "HE80", 780),
            ("36", "WIDE", 180),
        ] {
            let found = timer_s(&sections(channel, htmode), &radio(), &dbm(20));
            assert_eq!(found, want, "{channel} {htmode}");
        }
    }

    // --- The limit for weak clients ---

    const NOT_IN_EFFECT: &str = "the limit for weak clients is not in effect";

    fn below(n: i8) -> Setting {
        Refuse::Below(n).into()
    }

    fn weak(device: &Device) -> Order {
        Order {
            from: Refuse::Never.into(),
            to: below(-82),
            ..order(device)
        }
    }

    fn no_limit() -> Order {
        Order {
            radio: radio(),
            from: below(-82),
            to: Refuse::Never.into(),
            config: None,
        }
    }

    /// Runs the order, waits until nothing can happen any more, and gives the limit in the file.
    fn limited(device: &Device, order: &Order) -> (End, String) {
        let end = go(device, order);
        device.now.set(device.now.get() + 5000);
        device.tick();
        let refuse = device.refuse.borrow().clone();
        (end, refuse)
    }

    #[test]
    fn a_healthy_limit_change_is_kept() {
        // netifd can tell the number as a text.
        for faults in [&[][..], &[Fault::TextLimit]] {
            let device = Device::new(faults);
            assert_eq!(
                limited(&device, &weak(&device)),
                (End::Kept, "-82".to_string()),
                "{faults:?}"
            );
            assert_eq!(*device.sent.borrow(), ["set", "apply", "confirm"]);
            assert_eq!(
                *device.sets.borrow(),
                [json!({"rssi_reject_assoc_rssi": "-82"})]
            );
        }
    }

    #[test]
    fn undo_of_a_limit_removes_the_option() {
        // The channel is not compared for an undo.
        for faults in [&[][..], &[Fault::WrongChannel]] {
            let device = Device::refusing("-82", faults);
            assert_eq!(
                limited(&device, &no_limit()),
                (End::Kept, String::new()),
                "{faults:?}"
            );
            assert_eq!(
                *device.sets.borrow(),
                [json!({"rssi_reject_assoc_rssi": ""})]
            );
            let body = device.body("uci.wireless");
            let option = body["values"]["radio0"].get("rssi_reject_assoc_rssi");
            assert!(option.is_none(), "{body}");
        }
    }

    #[test]
    fn each_fault_of_a_limit_change_ends_in_the_old_config() {
        for (fault, part) in [
            (Fault::OldLimit, NOT_IN_EFFECT),
            (Fault::WrongChannel, "on channel 40 and not on 36"),
            (Fault::Silent, "not on air"),
        ] {
            let device = Device::new(&[fault]);
            let (end, refuse) = limited(&device, &weak(&device));
            let End::RolledBack(why) = end else {
                panic!("{fault:?}: {end:?}");
            };
            assert!(why.contains(part), "{fault:?}: {why}");
            assert_eq!(refuse, "", "{fault:?}");
            assert!(!device.sent.borrow().contains(&"confirm"), "{fault:?}");
        }
        let device = Device::refusing("-82", &[Fault::OldLimit]);
        let (end, refuse) = limited(&device, &no_limit());
        assert_eq!(end, End::RolledBack(NOT_IN_EFFECT.to_string()));
        assert_eq!(refuse, "-82");
        assert!(!device.sent.borrow().contains(&"confirm"));
    }

    #[test]
    fn a_limit_that_someone_else_set_is_not_replaced() {
        let device = Device::new(&[]);
        let order = weak(&device);
        device.refuse.replace("-80".to_string());
        let why = "wireless.radio0.rssi_reject_assoc_rssi is set now".to_string();
        assert_eq!(go(&device, &order), End::NotStarted(why));
        assert!(device.sent.borrow().is_empty());
    }

    #[test]
    fn an_interrupted_limit_change_is_settled_from_the_device() {
        let c = Change {
            from: Refuse::Never.into(),
            to: below(-82),
            ..change("a", State::Started)
        };
        let later = T0 + 100_000;
        let look = |c: &Change, device: &Device| resolved(c, later, device, &secrets()).0;
        let moved = |refuse: &str, faults: &[Fault]| {
            let device = Device::new(faults);
            device.refuse.replace(refuse.to_string());
            device
        };
        assert_eq!(look(&c, &moved("-82", &[])), State::Kept);
        assert_eq!(look(&c, &moved("", &[])), State::RolledBack);
        assert_eq!(look(&c, &moved("-82", &[Fault::OldLimit])), State::Open);
        assert_eq!(look(&c, &moved("-80", &[])), State::Open);
    }

    #[test]
    fn values_and_texts_of_a_limit() {
        for (text, want) in [("-90", -90), ("-82", -82), ("-75", -75)] {
            assert_eq!(Refuse::parse(text), Some(Refuse::Below(want)), "{text}");
        }
        for bad in [
            "-91", "-74", "0", "", "-082", "+82", " -82", "82", "-82.0", "auto",
        ] {
            assert_eq!(Refuse::parse(bad), None, "{bad}");
        }
        assert_eq!(Refuse::Never.to_string(), "not set");
        assert_eq!(below(-82).to_string(), "-82 dBm");
        for (setting, form) in [
            (Setting::from(Refuse::Never), json!("never")),
            (below(-82), json!({"below": -82})),
        ] {
            assert_eq!(serde_json::to_value(setting).unwrap(), form);
            let back: Setting = serde_json::from_value(form).unwrap();
            assert!(matches!(back, Setting::Refuse(_)), "{back:?}");
            assert_eq!(back, setting);
        }
    }

    #[test]
    fn the_limit_is_read_from_the_config() {
        let sections = |refuse: &str| {
            let device = Device::new(&[]);
            device.refuse.replace(refuse.to_string());
            uci::sections(&device.body("uci.wireless")).unwrap()
        };
        let other = RadioName::parse("radio9").unwrap();
        for (text, want) in [
            ("", Some(Refuse::Never)),
            ("-82", Some(Refuse::Below(-82))),
            ("-60", None),
        ] {
            let found = sections(text);
            assert_eq!(action::refuse_of(&found, &radio()), want, "{text}");
            assert_eq!(
                action::setting_like(&found, &radio(), &below(-75)),
                want.map(Setting::Refuse),
                "{text}"
            );
            assert_eq!(action::refuse_of(&found, &other), None, "{text}");
            assert_eq!(action::setting_like(&found, &other, &below(-75)), None);
        }
    }

    // --- 802.11b rates ---

    /// Runs a change of `legacy_rates`, and gives the value in the file when all is over.
    fn rated(device: &Device, from: OldRates, to: OldRates, undo: bool) -> (End, String) {
        let order = Order {
            from: from.into(),
            to: to.into(),
            ..order(device)
        };
        let config = order.config.clone().filter(|_| !undo);
        let end = go(device, &Order { config, ..order });
        device.now.set(device.now.get() + 5000);
        device.tick();
        let rates = device.rates.borrow().clone();
        (end, rates)
    }

    #[test]
    fn old_rates_go_off_and_come_back() {
        let device = Device::rated("1", &[]);
        let end = rated(&device, OldRates::On, OldRates::Off, false);
        assert_eq!(end, (End::Kept, "0".to_string()));
        assert_eq!(*device.sets.borrow(), [json!({"legacy_rates": "0"})]);
        // The channel is not compared for an undo.
        for faults in [&[][..], &[Fault::WrongChannel]] {
            let device = Device::rated("0", faults);
            let end = rated(&device, OldRates::Off, OldRates::On, true);
            assert_eq!(end, (End::Kept, "1".to_string()), "{faults:?}");
        }
    }

    #[test]
    fn a_failed_change_of_old_rates_ends_in_the_old_config() {
        for (fault, part) in [
            (Fault::SameRates, "the new legacy_rates is not in effect"),
            (Fault::WrongChannel, "on channel 40 and not on 36"),
            (Fault::Silent, "not on air"),
        ] {
            let device = Device::rated("1", &[fault]);
            let (end, rates) = rated(&device, OldRates::On, OldRates::Off, false);
            let End::RolledBack(why) = end else {
                panic!("{fault:?}: {end:?}");
            };
            assert!(why.contains(part), "{fault:?}: {why}");
            assert_eq!(rates, "1", "{fault:?}");
        }
        let device = Device::rated("0", &[Fault::SameRates]);
        let (end, rates) = rated(&device, OldRates::Off, OldRates::On, true);
        assert!(matches!(end, End::RolledBack(_)), "{end:?}");
        assert_eq!(rates, "0");
        // Someone else turned them off, or removed the option.
        for now in ["0", ""] {
            let device = Device::rated(now, &[]);
            let (end, _) = rated(&device, OldRates::On, OldRates::Off, false);
            assert!(matches!(end, End::NotStarted(_)), "{end:?}");
            assert!(device.sent.borrow().is_empty());
        }
    }

    #[test]
    fn texts_of_old_rates() {
        for (text, want) in [
            ("1", Some(OldRates::On)),
            ("0", Some(OldRates::Off)),
            ("on", None),
            ("true", None),
            ("", None),
        ] {
            assert_eq!(OldRates::parse(text), want, "{text}");
        }
        for (value, text) in [
            (OldRates::On, "old_rates_on"),
            (OldRates::Off, "old_rates_off"),
        ] {
            let setting = Setting::from(value);
            assert_eq!(serde_json::to_value(setting).unwrap(), json!(text));
            let back: Setting = serde_json::from_value(json!(text)).unwrap();
            assert_eq!(back, setting);
        }
    }

    // --- All faults together ---

    const FAULTS: [Fault; 32] = [
        Fault::Silent,
        Fault::WrongChannel,
        Fault::OneMissing,
        Fault::RadarCheck,
        Fault::Cut(20),
        Fault::Cut(60),
        Fault::Cut(70),
        Fault::Cut(80),
        Fault::Cut(85),
        Fault::Cut(90),
        Fault::Cut(95),
        Fault::Cut(4000),
        Fault::ApplyLost,
        Fault::ApplyDropped,
        Fault::ApplyRefused,
        Fault::SetRefused,
        Fault::ConfirmLost,
        Fault::ConfirmDropped,
        Fault::RollbackDropped,
        Fault::Restart,
        Fault::OtherApply,
        Fault::Edited,
        Fault::Expired,
        Fault::Width(20),
        Fault::OddClass,
        Fault::NoClass,
        Fault::Power(23),
        Fault::Power(16),
        Fault::NoPower,
        Fault::OldLimit,
        Fault::SameRates,
        Fault::TextLimit,
    ];

    /// The values in the file, and the edit of someone else.
    fn filed(device: &Device) -> (Staged, String) {
        let values = (
            device.file.borrow().clone(),
            device.htmode.borrow().clone(),
            device.txpower.borrow().clone(),
            device.refuse.borrow().clone(),
            device.rates.borrow().clone(),
        );
        (values, device.country.borrow().clone())
    }

    /// What the answer of wrtscope gets wrong, for a change of `kind` on a device with `faults`.
    fn wrong_end(kind: usize, faults: &[Fault]) -> Option<String> {
        let device = match kind {
            1 => Device::wide(faults),
            4 => Device::rated("1", faults),
            _ => Device::new(faults),
        };
        let old = filed(&device);
        let (order, spoils): (Order, &[Fault]) = match kind {
            0 => (order(&device), &[]),
            1 => (
                narrower(&device),
                &[Fault::Width(20), Fault::OddClass, Fault::NoClass],
            ),
            2 => (
                less(&device),
                &[Fault::Power(23), Fault::Power(16), Fault::NoPower],
            ),
            3 => (weak(&device), &[Fault::OldLimit]),
            _ => {
                let order = Order {
                    from: OldRates::On.into(),
                    to: OldRates::Off.into(),
                    ..order(&device)
                };
                (order, &[Fault::SameRates])
            }
        };
        let mut new = old.clone();
        match kind {
            0 => new.0.0 = "149".to_string(),
            1 => new.0.1 = "HE40".to_string(),
            2 => new.0.2 = "20".to_string(),
            3 => new.0.3 = "-82".to_string(),
            _ => new.0.4 = "0".to_string(),
        }
        let end = go(&device, &order);
        let at_the_end = filed(&device);
        device.now.set(device.now.get() + 5000);
        device.tick();
        let later = filed(&device);

        let bad_radio = [
            Fault::Silent,
            Fault::WrongChannel,
            Fault::OneMissing,
            Fault::RadarCheck,
        ];
        let bad = |f: &Fault| bad_radio.contains(f) || spoils.contains(f);
        // Only these take the knowledge or the rollback away.
        let blind = |f: &Fault| {
            matches!(
                f,
                Fault::Cut(4000)
                    | Fault::Restart
                    | Fault::OtherApply
                    | Fault::ConfirmLost
                    | Fault::Expired
            )
        };
        let right = match &end {
            End::Kept => at_the_end == new && later == new && !faults.iter().any(bad),
            End::RolledBack(_) => at_the_end == old && later == old,
            End::NotStarted(_) => later == old && device.applied_at.get().is_none(),
            End::Open(_) => faults.iter().any(blind),
        };
        (!right).then(|| format!("{end:?}, then {at_the_end:?}, then {later:?}"))
    }

    /// Each fault and each pair of faults, for each kind of change.
    #[test]
    fn the_answer_is_right_for_all_faults_together() {
        for kind in 0..5 {
            for (n, first) in FAULTS.iter().enumerate() {
                for second in &FAULTS[n..] {
                    let faults = [*first, *second];
                    let wrong = wrong_end(kind, &faults);
                    assert_eq!(wrong, None, "change {kind}, {faults:?}");
                }
            }
        }
    }
}
