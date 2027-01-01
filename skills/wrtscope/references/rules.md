# Rules

One section for each rule that `wrtscope check` can report. `wrtscope explain <RULE>`
prints one section. The thresholds are the defaults. They were checked at one site only. The owner can
change some of them in the config. `check` then prints them.

Words used below:

- Newest snapshot: the last `collect`. A snapshot rule judges only this one.
- Window: the newest 100 snapshots (25 hours at one each 15 minutes), for the devices in the
  newest snapshot.
- Log window: the recorded log of the 7 days before the newest snapshot.
- Active radio: not disabled, with at least one interface.
- A rule that reads radios is also INDET when `network.wireless.status` cannot be read.
- No recorded snapshot, or no device in it, gives INDET.

## governance.channel_auto

- Looks at: UCI `channel` of each active radio in the newest snapshot. No threshold.
- Info: the channel is `auto`, `0` or not set.
- Warn: never.
- INDET: `uci.wireless` has no data for the radio, or the value is not a number or `auto`.
- Causes: the OpenWrt default. A client or mesh interface on the radio needs `auto` or the
  channel of the uplink.
- Next: `wrtscope inspect radios`, `wrtscope series airtime`, `wrtscope history --match channel`.
- A person can: set a fixed channel, only with a measured reason such as high airtime. Do not
  set one on a radio that carries a mesh or uplink.
- Wrong if: the committed config has a channel number.

## governance.channel_not_in_effect

- Looks at: each enabled AP interface of the newest snapshot: hostapd state, and UCI `channel`
  against the operating channel. Radar lines of the log window are added for 5 GHz.
- Info: never.
- Warn: hostapd does not run an interface (the SSID is not on air), or a fixed UCI channel is
  not the operating channel.
- INDET: hostapd still starts (such as a DFS radar check), or its state or the channel is
  not known.
- Causes: radio firmware or setup failure, config committed but not reloaded, a radar event, or
  an uplink that sets the channel.
- Next: `wrtscope inspect wlans`, `wrtscope inspect radios`, `wrtscope events`,
  `wrtscope diff --since 7d`.
- A person can: read `logread` on the device, reload Wi-Fi, or restart the device.
- Wrong if: hostapd says `ENABLED` and the operating channel equals the UCI channel.

## governance.width_not_in_effect

- Looks at: UCI `htmode` against the operating width of each radio on air, newest snapshot.
- Info: never.
- Warn: the two widths differ.
- INDET: no UCI data, an `htmode` that is not understood, or no operating width.
- Causes: on 2.4 GHz, 20/40 MHz coexistence with neighbors (`noscan` not set). On 5 and 6 GHz,
  a channel or country that does not permit the width, or config not reloaded.
- Next: `wrtscope inspect radios`, `wrtscope series airtime`, `wrtscope history --match htmode`.
- A person can: set `htmode` to the width that the radio can use. Do not force 40 MHz on
  2.4 GHz near other networks.
- Wrong if: the operating width equals the `htmode` width.

## governance.tx_power_auto_or_max

- Looks at: UCI `txpower` and the operating power against the highest value of
  `iwinfo.txpowerlist`, newest snapshot. Only with two or more APs.
- Info: `txpower` is not set, or the operating power is at the maximum or above.
- Warn: never.
- INDET: nothing was found and the UCI data or the power is not known.
- Causes: the OpenWrt default. On a site with several APs, high power can keep a client on a
  far AP, which hears the client weaker than the client hears it.
- Next: `wrtscope inspect radios`, `wrtscope series clients`, `wrtscope events --since 7d`.
- A person can: lower `txpower` one step, and watch the signal of the weakest clients. Do
  nothing if no client has a problem.
- Wrong if: a `txpower` value is set and the operating power is below the maximum.

## governance.tx_power_band_imbalance

- Looks at: the strongest 2.4 GHz and 5 GHz operating power of each device with both bands on
  air, newest snapshot. Conducted power; antenna gain is not known.
- Info: 5 GHz is less than 6 dB above 2.4 GHz, with one AP.
- Warn: the same, with two or more APs.
- INDET: a band, on-air state or power is not known, or no device has both bands on air.
- Causes: default power on both bands. Clients can then stay on 2.4 GHz.
- Next: `wrtscope inspect radios`, `wrtscope inspect clients`.
- A person can: lower the 2.4 GHz `txpower`, then check that far clients keep enough signal.
- Wrong if: the 5 GHz power is 6 dB or more above the 2.4 GHz power.

## governance.band_2g_overlap_risk

- Looks at: channel, width and country of each 2.4 GHz radio on air, newest snapshot.
- Info: the radio is not on channel 1, 6 or 11 with 20 MHz. A 1/5/9/13 plan at 20 MHz is
  accepted when the country is set and is not US, CA or TW.
- Warn: never.
- INDET: the on-air state, band, channel or width is not known.
- Causes: `auto` channel, 40 MHz width, or an old channel plan.
- Next: `wrtscope inspect radios`, `wrtscope series airtime`.
- A person can: set 20 MHz on channel 1, 6 or 11. Keep a planned 1/5/9/13 layout.
- Wrong if: the radio runs on channel 1, 6 or 11 with 20 MHz.

## governance.min_rssi_active

- Looks at: `rssi_reject_assoc_rssi` and `rssi_ignore_probe_request` of each radio and AP
  interface, newest snapshot.
- Info: one of them is below zero.
- Warn: never.
- INDET: a value is not zero or negative, or the radio has no UCI data.
- Causes: a person set it to keep weak clients away. These options refuse entry. They do not
  disconnect a client that is connected.
- Next: `wrtscope series clients`, `wrtscope inspect clients`,
  `wrtscope history --match rssi`.
- A person can: remove the option when a client cannot connect at the edge of the cell.
- Wrong if: both options are 0 or not set.

## governance.wlan_roaming_assistant_active

- Looks at: the config of DAWN or usteer on each device that runs it (its ubus object
  answers), newest snapshot.
- Info: DAWN `kicking` is 1, 2 or 3 (3 when not set), or usteer has `min_snr`,
  `roam_trigger_snr` or `load_kick_enabled` on.
- Warn: never. Neither daemon installed gives nothing.
- INDET: the daemon state or a value cannot be read.
- Causes: the steering daemon can move or disconnect clients by design.
- Next: `wrtscope events`, `wrtscope history --match kicking`.
- A person can: change the thresholds or the kicking mode, with the same daemon settings on
  all APs, if clients are moved too often.
- Wrong if: these settings are off, or the daemon does not run.

## governance.wlan_protocol_hygiene

- Looks at: the AP interfaces of each active radio, newest snapshot.
- Info: 4 or more AP SSIDs on one radio; on 2.4 GHz, 802.11b rates (`legacy_rates` without
  `require_mode`, or a rate below 6000 or equal to 11000); `dtim_period` 1; `ieee80211r`
  without `ieee80211k` or `rrm_neighbor_report`; `ieee80211w` 2 with WPA2 only.
- Warn: never.
- INDET: the band is not known, the 2.4 GHz radio has no UCI data, or a value is not valid.
- Causes: old defaults, copied configs, settings for a special client.
- Next: `wrtscope inspect wlans`, `wrtscope series airtime`.
- A person can: change one setting, after a check that no client needs the old value.
- Wrong if: the committed config does not have the named setting.

## governance.optimizer_state

- Looks at: what can change radios without a person, newest snapshot: enabled `wifi_schedule`
  entries (global switch on), `auto` channels of active radios, a running usteer, and a running
  DAWN that kicks or refuses clients.
- Info: at least one of them.
- Warn: never.
- INDET: a config or daemon state cannot be read, or `enabled` is not a boolean.
- Causes: a scheduled Wi-Fi off time, default `auto` channels, installed steering.
- Next: `wrtscope history`, `wrtscope events`, `wrtscope inspect radios`.
- A person can: keep it in mind when a change appears with no person behind it.
- Wrong if: there is no schedule, the channels are fixed and no daemon is active.

## governance.firmware_skew

- Looks at: `system.board` of the newest snapshot, grouped by `board_name`.
- Info: devices with the same board have a different release version or revision.
- Warn: never.
- INDET: `system.board` is absent or has no board name, version or revision.
- Causes: one device was upgraded later, or an upgrade failed.
- Next: `wrtscope inspect devices`.
- A person can: upgrade one device at a time, with a config backup.
- Wrong if: all devices of that board report the same version and revision.

## governance.dfs_radar_recurring

- Looks at: `DFS-RADAR-DETECTED` lines of hostapd in the log window, counted by frequency.
- Info: 2 detections on one frequency.
- Warn: 3 or more.
- INDET: no finding, the radio can use a DFS channel (5250 to 5350 or 5470 to 5725 MHz), and
  the log is complete for less than 90% of the 24 hours before the newest snapshot. The same
  after one detection. Also when the radios are not known.
- Causes: radar near the site (weather, airport), or a driver that detects false radar.
- Next: `wrtscope events --since 7d`, `wrtscope inspect radios`,
  `wrtscope series airtime`.
- A person can: set a fixed channel outside that range, when the loss of airtime matters.
- Wrong if: a complete log of the next 7 days has fewer than 2 detections on that frequency.

## governance.collector_behind_binary

- Looks at: the sources that the newest snapshot planned against the sources that this binary
  collects.
- Info: some sources were not planned. An older collector wrote the snapshot.
- Warn: never.
- INDET: no snapshot, or a device had no connection.
- Causes: the scheduled job runs an older binary than the one you run now.
- Next: `wrtscope doctor`, then `wrtscope collect`.
- A person can: update the binary that the scheduled job uses.
- Wrong if: a new snapshot from the scheduled job plans these sources.

## governance.collector_transport_failures

- Looks at: the newest 50 collection runs and the requests of the newest 50 snapshots.
- Info: the ACL refused some calls. The ACL is incomplete. A later answer to the same call ends this.
- Warn: a device failed in 10% of the runs or more (at least 2 runs), or 10% of its requests
  failed (at least 2).
- INDET: fewer than 5 runs are recorded. Refused calls are still reported.
- Causes: device down or busy, wrong address or password, a certificate problem, an old ACL.
- Next: `wrtscope doctor`, `wrtscope config acl`.
- A person can: fix the network path or the login, or install the current ACL on the device.
- Wrong if: the next runs reach the device and the share falls below 10%.

## capacity.own_site_channel_overlap

- Looks at: pairs of radios on air on different devices, newest snapshot: same band and
  frequency ranges that overlap. Radios with a client or mesh interface are left out.
- Info: the ranges overlap. This shows the plan, not contention.
- Hearing: a scan of one radio can list the other. The evidence gives the strongest level in
  either direction, or says that it is not known. There is no finding when both have a scan of
  the last 24 hours and neither hears the other at -82 dBm or more, unless the air time of both
  is at the Warn level.
- Warn: both radios measured a median of 40% or more air time used by others in 6 or more
  intervals on this channel. An upper bound does not count.
- INDET: the on-air state or the occupied frequencies of a radio are not known.
- Causes: same or `auto` channels, wide channels, more than 3 APs on 2.4 GHz.
- Next: `wrtscope inspect radios`, `wrtscope series airtime`,
  `wrtscope history --match channel`.
- A person can: move one AP to a free channel, or use a smaller width.
- Wrong if: the frequency ranges of the two radios do not overlap.

## capacity.neighbor_cci_strong

- Looks at: the newest scan of each radio, 24 hours old at most, newest snapshot. Networks are
  grouped into transmitters. A transmitter of others counts from -72 dBm when its frequencies
  overlap ours.
- Grouping: an estimate from the addresses. Networks with the same primary frequency, the same
  octets 2 to 5 of the BSSID, and signals no more than 6 dB apart are one transmitter.
- Info: one or more strong transmitters of others. Also the most when an own BSSID is not known.
- Warn: also a measured median of 40% or more air time used by others on this channel. An upper
  bound does not count.
- INDET: no scan, a scan from before the site moved (the Wi-Fi uplink is another AP of others
  now), an empty scan, a row that cannot be read, a radio with a client or mesh
  interface, not on air, or with unknown frequencies.
- Causes: networks of neighbors near the AP, wide channels.
- Next: `wrtscope propose`, which names a better channel only when it has the proof.
  `wrtscope collect --neighbors --device <NAME>` disturbs clients: ask the owner first. Then
  run `wrtscope collect`, because `propose` needs all devices in the newest snapshot.
- A person can: agree on channels with the neighbor, move the AP, or use a smaller width.
- Wrong if: a new scan shows no network at -72 dBm or more on these frequencies.

## capacity.client_load_uneven

- Looks at: two radios on air on different devices, same band and a common SSID, on their
  present channels over 6 or more intervals. One is full: median busy 70% or more and a median
  of 10 clients or more. The other is free: median busy below 40%, and the full one has 3 times
  its clients or more (at least 3 times 1). Radios that do not hear each other are left out.
- Info: one finding for each full radio, with each free radio. Not calibrated.
- Warn: never.
- INDET: radios not known, or a client list read in fewer than 6 of the intervals. Quiet with
  less air time data: `capacity.radio_busy_sustained` says that.
- Causes: clients prefer the first AP that they found, transmit power, the place of the APs.
- Next: `wrtscope series clients`, `wrtscope series airtime`, `wrtscope inspect clients`.
- A person can: change the power or place of an AP. A client selects its AP.
- Wrong if: later intervals show this radio below 70% busy, or like numbers of clients.

## capacity.wide_channel_in_crowded_air

- Looks at: a radio on air, 40 MHz or wider, others measured at 40% or more of the air time
  (not an upper bound, 6 or more intervals), and a scan of 24 hours at most. Transmitters of
  others at -82 dBm or more, on the present span and on each narrower block with the primary
  channel. Uplink radios are left out: the other device sets their channel.
- Info: a narrower block has 2 fewer transmitters and half of them or fewer. Widest such block.
- Warn: never.
- INDET: only with the width and air time above: no scan, an empty scan or a row that cannot be
  read, blocks not computed (80+80, 320 MHz, 6 GHz), or radios not known.
- Causes: many networks near the AP and a wide channel.
- Next: `wrtscope inspect radios`, `wrtscope series airtime`.
- A person can: set a narrower width. A narrower channel has a lower top speed.
- Wrong if: a new scan shows more than half of the transmitters in the narrower block.

## coverage.classification

- Looks at: `uci.configs` of each device against the packages that wrtscope collects:
  wireless, network, system, dhcp, firewall, usteer, dawn, mwan3, sqm, wifi_schedule.
- Info: the device has other config packages. Changes there are not seen.
- Warn: never.
- INDET: `uci.configs` is absent or cannot be read.
- Causes: normal. Most devices have packages such as `dropbear` or `uhttpd`.
- Next: `wrtscope history` shows only the collected packages.
- A person can: nothing is needed. Remember the limit when a change is not found.
- Wrong if: all config packages of the device are collected.

## ap_health.uplink_speed_below_max

- Looks at: each wired port with a link in `network.device.status`, newest snapshot. The limit
  is the highest speed that both ends advertise. Also the ports of a `swconfig` switch.
- Info: a switch port runs at 10 or 100 Mbit/s. The limit of the peer is not known.
- Warn: a port runs below the highest common speed.
- INDET: the speed, the modes of the peer or a common speed are not reported.
- Causes: a bad cable or connector, a slow peer, a power-saving peer.
- Next: `wrtscope inspect ports`, `wrtscope series ports`, `wrtscope events`.
- A person can: change the cable, then the port, then look at the peer.
- Wrong if: the link runs at the highest common speed, or the peer offers no more.

## ap_health.poe_budget_high

- Looks at: `poe info` of `realtek-poe` and the `pse` table of each port in
  `network.device.status`, newest snapshot, one finding for each device.
- Info: the consumption is 75% of the power budget or more.
- Warn: 85% or more, or a port has a PoE fault and is not disabled.
- INDET: no device reports PoE (a switch with a supported Realtek PoE chip needs the package
  `realtek-poe`), the budget or a port status is not reported, or `poe info` fails.
- Causes: too many or too large powered devices, a damaged cable or device, a short circuit.
- Next: `wrtscope inspect ports`, `wrtscope events`, `wrtscope diff`.
- A person can: move a powered device to another supply, or check the cable of a faulted port.
- Wrong if: a later read is below 75% of the budget with no fault.

## capacity.ap_retry_share

- Looks at: retry counter differences of all clients of one device, in UTC hours before the
  newest hour that have 200 packets or more. Index = retries / (packets + retries).
- Info: the median index of 3 or more such hours is above 20%.
- Warn: never. The limit comes from one site, and the index is not a share of frames.
- INDET: fewer than 3 such hours, or the radios are not known.
- Causes: interference, weak or far clients, hidden stations, or how the driver counts.
- Next: `wrtscope series clients`, `wrtscope series airtime`, `wrtscope inspect clients`.
- A person can: find whether one client causes it. Do not tune the site from this alone. It
  shares its input with `capacity.radio_tx_retry_sustained`.
- Wrong if: later hours have a median index of 20% or less.

## capacity.radio_tx_retry_sustained

- Looks at: the same retry index for each radio, in intervals of the window with 100 packets
  or more.
- Info: the median of 6 or more intervals is 20% or more.
- Warn: never. The limit comes from one site, and the index is not a share of frames.
- INDET: fewer than 6 usable intervals, or the radios are not known.
- Causes: interference, weak or far clients, hidden stations, or how the driver counts.
- Next: `wrtscope series clients`, `wrtscope series airtime`, `wrtscope diff --since 1d`.
- A person can: compare with another radio, and look for one weak client.
- Wrong if: later intervals have a median index below 20%.

## capacity.airtime_not_self_sustained

- Looks at: survey differences of each radio on its newest frequency and width. Others = busy
  time minus own transmit time minus receive time from own clients. Never the survey rx time.
- Info: the median of 6 or more intervals is 40% or more, but the driver does not report
  client airtime, so the value is an upper bound.
- Warn: the same, with client airtime.
- INDET: fewer than 6 usable intervals.
- Causes: neighbor networks, your other APs on the same channel, non-Wi-Fi sources.
- Next: `wrtscope series airtime`, `wrtscope inspect radios`.
- A person can: move to another channel, after a look at what the other channel carries.
- Wrong if: later intervals on this channel have a median below 40%.

## capacity.radio_busy_sustained

- Looks at: survey differences of each radio on its newest frequency and width. Busy time,
  and its split: own transmit time, receive time from own clients, others.
- Info: the median busy time of 6 or more intervals is 70% or more, and others alone make
  `capacity.airtime_not_self_sustained` a Warn on this radio. That rule has the main cause.
- Warn: the median busy time is 70% or more in all other cases.
- INDET: fewer than 6 usable intervals, or the radios are not known.
- Causes: many clients, slow clients, many SSIDs, neighbor networks.
- Next: `wrtscope series airtime`, `wrtscope series clients`, `wrtscope inspect clients`.
- A person can: compare the split and the number of clients before any change.
- Wrong if: later intervals on this channel have a median below 70%.

## ap_health.radio_silent

- Looks at: radios that hostapd runs in the newest read, and their transmit time in the two
  newest intervals.
- Info: never.
- Warn: in both intervals, transmit time is below 0.05% of the active time. Beacons alone
  need more.
- INDET: fewer than 2 usable intervals, or the driver never counted transmit time.
- Causes: the firmware or driver of the radio failed while hostapd says `ENABLED`.
- Next: `wrtscope series airtime`, `wrtscope inspect wlans`, `wrtscope events`.
- A person can: check with a second device that sees beacons, then restart Wi-Fi or the device.
- Wrong if: another device sees the beacons of this radio.

## coverage.client_signal_sustained

- Looks at: the signal of each client as the AP hears it, in UTC hours before the newest hour
  with 2 samples or more.
- Info: never.
- Warn: the median of the hourly medians of 3 or more hours is -72 dBm or less.
- INDET: the best client of the device has fewer than 3 such hours.
- Causes: distance, walls, a weak client antenna or transmit power.
- Next: `wrtscope inspect clients`, `wrtscope series clients`, `wrtscope events`.
- A person can: move the AP or the client, or use another AP. More AP power does not make
  the client louder.
- Wrong if: later hours have a median above -72 dBm.
- More than 5 clients of one device give one finding, which names the 5 worst.

## throughput.client_rate_concentrated_low

- Looks at: the last receive rate from each client in each read of the window. A client of
  802.11n or later sends control frames at old rates, so only its frames with an MCS count.
- Info: 8 samples or more, 80% of them at MCS 0, and a median inactive time below 10 s. For an
  older client, 6000 kbit/s or less instead of MCS 0.
- Warn: never.
- INDET: the best client has fewer than 8 samples, or the inactive time is not reported.
- Causes: weak signal, interference, an old client. An idle client often sends at the lowest
  rate.
- Next: `wrtscope inspect clients`, `wrtscope series clients`.
- A person can: compare with the signal of the client before any change.
- Wrong if: later samples have more than 20% above 6000 kbit/s, or above MCS 0 for a client of
  802.11n or later.
- More than 5 clients of one device give one finding, which names the 5 worst.

## throughput.client_tx_retry_sustained

- Looks at: the retry index to each client, in intervals with 50 packets or more.
- Info: the median of 8 or more intervals is 20% or more.
- Warn: never. The limit comes from one site, and the index is not a share of frames.
- INDET: no client has 8 usable intervals.
- Causes: weak signal, interference, power save of the client, or how the driver counts.
- Next: `wrtscope series clients`, `wrtscope inspect clients`.
- A person can: check the signal and the position of this client first.
- Wrong if: later intervals have a median index below 20%.
- More than 5 clients of one device give one finding, which names the 5 worst.

## roaming.client_alternate_ap_observed

- Looks at: the DAWN hearing map, or the client list of usteer, in each read:
  clients at -72 dBm or less on one AP that another AP hears on the same SSID.
- Info: the other AP hears the client 6 dB better or more in 3 or more reads.
- Warn: never.
- INDET: no DAWN or usteer, no BSSID of another AP, usteer knows no other AP, or the data has
  none of the SSIDs. `usteer.remote_info: refused by the ACL` needs a new ACL from `config acl`.
- Causes: the client keeps its AP, or the client moved. The map can hold old values.
- Next: `wrtscope events --since 1d`, `wrtscope inspect clients`.
- A person can: compare the two places. Steering changes are a person's choice.
- Wrong if: later reads do not show the other AP 6 dB better.
- More than 5 clients of one device give one finding, which names the 5 worst.

## ap_health.port_speed_renegotiated

- Looks at: the link speed of each wired and switch port in each read of the window.
- Info: the newest change of speed of a port is downward.
- Warn: never.
- INDET: fewer than 2 reads with a status or a speed.
- Causes: a bad cable or connector, a new or power-saving peer.
- Next: `wrtscope series ports`, `wrtscope inspect ports`.
- A person can: change the cable and see if the speed returns.
- Wrong if: a later read shows the old speed or more.

## ap_health.port_errors_or_flaps_climbing

- Looks at: receive and transmit error differences and link change differences of wired
  ports, in intervals without a restart. Also the spanning tree state of bridge ports. Link
  changes and that state only for `eth0`, `eth1`, `wan` and `lan1` to `lan4`.
- Info: the spanning tree blocks a port in the newest 2 reads. There is a second path: a loop,
  or a spare cable. Ask the person if it is on purpose. Also Info: 0.01% or more of the packets
  have errors on the internal link to the switch chip. That link has no cable.
  Also Info: the receive buffer was full 10 times or more, and in 0.01% or more of the received
  packets. The device was too slow for a burst. The cable is not the cause. Not calibrated.
- Warn: errors in 2 or more intervals, or 10 or more errors, or 4 or more link changes. Info
  when this is only so because of a gap: 12 hours or more without a record, and 4 times the usual.
- INDET: no usable interval, counters not reported, or switch ports, which have no counters.
- Causes: cable, connector, peer or driver. A peer that sleeps also changes the link.
- Next: `wrtscope series ports`, `wrtscope events`.
- A person can: change the cable or the port.
- Wrong if: later intervals under the same traffic have no new errors or link changes.

## ap_health.cpu_elevated_above_baseline

- Looks at: CPU load of each interval from `/proc/stat`, in the window.
- Info: never.
- Warn: the median of the newest 3 intervals is 25 points or more above the median of the
  earlier ones.
- INDET: fewer than 12 usable intervals.
- Causes: more traffic, a new service, a stuck process. A rise that lasts becomes the
  baseline.
- Next: `wrtscope series cpu`, `wrtscope events`, `wrtscope diff --since 1d`.
- A person can: look at `top` on the device.
- Wrong if: later intervals are near the earlier median.

## ap_health.device_temperature_elevated

- Looks at: thermal zones and hwmon sensors. A sensor of a radio chip (name starts with
  `ath`, `mt7`, `phy`, `wifi` or `wlan`) has only the rise test.
- Info: a chip sensor is at 75 C or more.
- Warn: it is at 85 C or more, or the median of the newest 3 reads of any sensor is 15 C or
  more above the earlier median.
- INDET: no sensor, not read in the newest read, or fewer than 12 reads with no finding.
- Causes: warm room, blocked air, high load, a wrong sensor.
- Next: `wrtscope series temperature`, `wrtscope series cpu`.
- A person can: check air flow and the place of the device.
- Wrong if: later reads are below the limits, or an external thermometer does not agree.

## ap_health.device_reboot_observed

- Looks at: the uptime between reads of the window, with 120 s of tolerance.
- Info: one restart.
- Warn: 2 or more restarts.
- INDET: no usable interval.
- Causes: an upgrade, a planned restart, a power cut, a watchdog or a crash.
- Next: `wrtscope series cpu`, `wrtscope events`, `wrtscope diff`.
- A person can: check the power supply and `logread` right after a restart.
- Wrong if: a record of an upgrade or a planned restart explains the times.

## ap_health.mesh_backhaul_degraded

- Looks at: signal minus noise of each peer of each client (`sta`) or mesh interface, and how
  long each link is up.
- Info: never.
- Warn: the median of 6 or more reads is below 20 dB. Or the link ended in 3 or more intervals of
  the last 24 hours. More losses in one interval count as one.
- INDET: no peer, no noise or signal (some drivers report no noise), fewer than 6 reads, or no
  link time. Losses are counted also without noise.
- Causes: distance, walls, antennas, low power, noise from others. For losses also radar, a new
  channel, or a restart at the other end.
- Next: `wrtscope inspect clients`, `wrtscope inspect radios`, `wrtscope events`.
- A person can: move the device, or use a cable.
- Wrong if: later reads have a median of 20 dB or more, or the link stays up for a day.

## ap_health.memory_or_storage_low

- Looks at: `system.info`: memory, root and tmp in the newest good read. The memory trend uses
  24 or more reads over 6 hours or more since the last restart, without the first hour.
- Info: root below 10% available. Or memory falls: the median of the last quarter of the reads
  is 5% of the total below the first, and at that rate none is left in less than 14 days.
- Warn: memory or tmp below 10% available, or root below 5%.
- INDET: a part is not reported or its total is 0, too few reads for the trend, or no good read.
- Causes: a leak, many services or packages, large files, a device without writable storage.
- Next: `wrtscope history`, then read `top` and `df` on the device.
- A person can: remove packages or files, stop a service, or restart the device.
- Wrong if: later reads have each part above its threshold and memory does not fall.

## roaming.client_ping_pong

- Looks at: connects and disconnects in the logs of two or more APs, and the signal and kind of the
  client in 7 days. A reversal is a roam A to B and back. Order is known only to 2 s.
- Info: 4 or more reversals in one hour, and a log has a gap in that time. Or the client is expected
  to move, and then only visits of 60 s or less count: `moving_clients` in the config lists it, it is
  an Apple Watch, or it is an Apple device whose signal on one radio changes by 15 dB or more. Or
  another client has such a signal, and fewer than 4 of the visits were that short.
- Warn: 4 or more reversals in one hour, the logs of all APs are complete in that time, and movement
  does not explain it.
- INDET: no finding and a log is complete for less than 90% of the last 24 hours, or
  connections that cannot be put in order could make 4.
- Causes: a weak edge (most roams with both APs at -70 dBm or lower), too much overlap (most with both
  higher), a daemon that kicks. The finding has the levels if 3 roams have them, as in the rule below.
- Next: `wrtscope events --since 1d`, `wrtscope series clients`, `wrtscope inspect radios`.
- A person can: change power or steering thresholds, one change at a time. List another client that
  is expected to move in `moving_clients`, and one that is not in `settled_clients`. Ask the owner.
  `check --all` names the clients that are expected to move, with the reason.
- Wrong if: complete logs show fewer than 4 reversals in each hour.

## roaming.client_roam_sticky_or_degraded

- Looks at: the signal before and after each roam in the logs of 7 days: 802.11k beacon
  reports (as the client hears the APs) or `usteer` lines (as the APs hear the client).
  A client needs 3 roams with both levels, within 30 s. The two views are never mixed.
- Info: sticky: median before a roam -78 dBm or lower. Degraded: 5 dB or more lower after,
  in 3 or more roams and 60% or more. The thresholds are not calibrated.
- Warn: never.
- INDET: no log shows a signal, or no client has 3 such roams. With no roam at all, a log
  complete for less than 90%. Do not install a steering daemon only for this.
- Causes: sticky client, hole in the coverage, a kick by a steering daemon. They look the same.
- Next: `wrtscope events --since 7d`, `wrtscope series clients`, `wrtscope inspect radios`.
- A person can: change power or steering thresholds, one change at a time.
- Wrong if: 3 later roams have a median before above -78 dBm and fewer than 60% drops.

## wan.health_degraded

- Looks at: devices with the role `router`: interfaces that had a default route, their state
  and uptime, link losses in the log, `mwan3` status, and the opt-in `ping` of the config.
- Info: one interruption; down or interrupted while another uplink (other `l3_device` or
  `device`, IPv4 route for IPv4) has the default route; a ping slow or lossy as usual.
- Warn: down now, default route gone, `mwan3` offline or error, or 2 or more interruptions.
  Ping: 50 ms or more in the 3 newest reads with a time or 100 ms or more in the newest, or
  3 or more packets lost in 12 reads. The older half of the reads, 12 or more, gives the usual
  values. Then a Warn also needs over 1.5 (3 reads) or 3 (newest) times the usual p90, over 2
  times the usual loss, or a new total loss (10% or fewer of those reads had no reply).
- INDET: no router, no default route, state or uptime not reported, or a log complete for
  less than 90% with no finding. Latency and loss: no `ping` set, refused or not readable.
- Causes: provider outage, modem, cable, DHCP or PPPoE renewal, a router restart, a full
  uplink, or a target that drops or delays pings. Always slow is normal for satellite or
  cellular, not for cable or fiber.
- Next: `wrtscope events --since 7d`, `wrtscope series ports`, `wrtscope config acl --ping`.
- A person can: check the modem and the cable, then the provider.
- Wrong if: later reads show the interface up, routed and not interrupted, or ping in limits.

## store

- Looks at: the snapshot files that `check` loads (the newest 100).
- Info: never.
- Warn: never.
- INDET: a snapshot file is damaged, so the rules ran without it.
- Causes: a disk fault, a partial copy, a file that was edited.
- Next: `wrtscope doctor`, `wrtscope check --verbose`.
- A person can: restore the file from a backup, or move it away.
- Wrong if: all snapshot files load.

## roaming.ssid_settings_differ

- Looks at: the enabled AP interfaces with the same SSID in the newest snapshot: password,
  encryption before `+`, `network`, 802.11r and `mobility_domain`. No threshold.
- Info: the encryption, the network, 802.11r or the mobility domain differs.
- Warn: the passwords differ, or the SSID is open on one device and not on another. On the
  radios of one device, only different passwords are a Warn.
- INDET: a setting cannot be read, or a password is not in `key` (such as `wifi-station` or
  `wifi-vlan` entries).
- Causes: a change on one device only, or a copy of an old config.
- Next: `wrtscope inspect wlans`, `wrtscope diff --since 7d`.
- A person can: give the SSID the same settings on each device, or give it a different name.
- Wrong if: all these interfaces have the same settings, or the difference is wanted.

## governance.country_differs

- Looks at: UCI `country` of each enabled radio in the newest snapshot. Case does not matter.
- Info: a radio has no country or `00` (world domain: low power, few channels), or two radios
  have different countries. One finding for the site.
- Warn: never.
- INDET: `uci.wireless` has no data for the radio, or the value cannot be read.
- Causes: the OpenWrt default, or a site that moved over a border.
- Next: `wrtscope inspect radios`, `wrtscope history --match country`.
- A person can: set the country of the place where the site is now, on each radio.
- Wrong if: all enabled radios have the same country code, not `00`.

## governance.wireless_config_not_applied

- Looks at: `uci.wireless` against the config that netifd runs, for each radio and its networks,
  newest snapshot. Networks pair by section name, then by content. Not compared: options that
  netifd sets itself, and options on one side only, except the main ones with `mac80211`.
- Info: a radio or a network runs, but is not saved. A service can add it.
- Warn: an option differs, a saved network does not run, or a network or radio that is saved as
  disabled runs. Values are shown only for channel, width, country and power.
- INDET: `uci.wireless` or the running config is missing, or the radio starts or stops.
- Causes: a commit without a reload, or an uncommitted change from a shell that runs now and is
  lost at a restart.
- Next: `wrtscope history`, then `uci changes wireless` on the device.
- A person can: reload Wi-Fi, which disconnects clients for some seconds, or restore the config.
- Wrong if: a later snapshot has equal saved and running config.

## governance.clock_wrong

- Looks at: the clock of each device against the clock of the collector, newest snapshot. The
  time zone is removed in steps of 15 minutes.
- Info: the difference is 30 s or more.
- Warn: the difference is more than 2 minutes after the time zone step, so it has no value.
- INDET: `system.info`, its `localtime` or the time of the request is missing.
- Causes: no internet at the start, no battery clock, NTP is off, or a wrong collector clock.
- Next: `wrtscope inspect system`, `wrtscope events`.
- A person can: check the collector clock, then NTP on the device.
- Wrong if: the device and the collector show the same time. A clock that is wrong by a whole
  multiple of 15 minutes cannot be seen here.

## capacity.uplink_shares_radio

- Looks at: each active radio with a client (`sta`) or mesh interface and an AP on air, newest
  snapshot. No threshold.
- Info: clients and uplink share the air, and the uplink sets the channel.
- Warn: never.
- INDET: the radios or the on-air state of the AP are not known.
- Causes: a repeater, a travel router or a wireless mesh. This is normal for them.
- Next: `wrtscope inspect wlans`, `wrtscope series airtime`.
- A person can: use a cable for the uplink, or serve busy clients on a radio with no uplink.
- Wrong if: the radio has no client or mesh interface, or no AP on air.
