# wrtscope

wrtscope records the state of OpenWrt devices over time, so you can see what changed
and when. It reads each device through the ubus API and stores what it reads.

<p>
  <img src="docs/flow.svg" width="860" alt="How wrtscope works: it reads your devices with a read-only login and records snapshots and logs. 45 rules check the record, and give findings, INDET lines and the changes of the configuration. If you permit it, wrtscope proposes one change, you approve it, the device undoes it when the health check fails, and grade tests the result.">
</p>

**Status: early.** wrtscope records devices, shows configuration changes, and checks the
configuration, the measurements and the device logs over time. You can record what you expect
from a change, and wrtscope tests it afterwards. The thresholds were checked at one small
site only. There is no release yet. wrtscope can also set the channel,
the width or the power of a radio, after your approval. Only the width was changed on a real radio,
one time; see [docs/OPENWRT.md](docs/OPENWRT.md#phase-6-improve).

## Build

You need Rust 1.101. With `rustup`, `rust-toolchain.toml` selects and installs it.

```sh
cargo build --release
```

## First use

```sh
wrtscope config init            # create the configuration
wrtscope config acl             # print the read-only rpcd login and ACL, for review
export WRTSCOPE_PASSWORD=...    # the device password, kept out of the config file
wrtscope collect --dryrun       # show each call, and make none
wrtscope collect                # store a snapshot and the new log entries
wrtscope collect --events       # only the logs: run this every two minutes
wrtscope check                  # run the rules on the stored data
wrtscope check --new            # only what is different from 24 hours before
wrtscope diff                   # show what changed since the snapshot before
wrtscope history                # show every recorded configuration change
wrtscope events                 # logins, writes, roams, radar, lost links and gaps in the logs
wrtscope inspect radios         # also: devices, wlans, clients, ports, all
wrtscope series airtime         # also: clients, cpu, temperature, ports
wrtscope explain                # list the rules; with a rule id, explain that rule
wrtscope metrics                # what a prediction can be about, with its usual values
wrtscope prune --keep 90d       # list old data; with --apply, delete it
wrtscope doctor                 # check the setup and collection health
```

Install the ACL on each device yourself. Collection only reads.

Exit codes: `0` nothing to report, `1` changes or a warning, `2` could not run. An `INDET`
line in `check` means that the data cannot decide, not that all is well.

## Adjust the check

Some clients move all the time, such as a phone or a watch, and their normal roams are no problem.
wrtscope finds Apple Watches, and other Apple devices whose signal shows that they move.
`check --all` names the ones that roam much. Correct this at the top of the config:

```toml
moving_clients = ["02:00:00:00:00:05"]    # moves too, such as an Android phone
settled_clients = ["02:00:00:00:00:06"]   # does not move
```

In the config, `[thresholds]` changes the limits of the rules, and `[[quiet]]` hides a finding that
you know:

```toml
[thresholds]
client_signal_dbm = -78

[[quiet]]
rule = "coverage.client_signal_sustained"
match = "02:00:00:00:00:09"     # optional: a part of the first line of the finding
why = "the garden sensor is far away"
until = "2027-06-30"            # optional: the last day, in UTC
```

`check` always prints how many findings are quiet and each limit that is not the default.
`check --all` prints the quiet ones too. `INDET` lines and configuration changes are never quiet.
`wrtscope config init` writes all limits with their ranges as comments.

## Test a change

Record the prediction first, then make the change yourself:

```sh
wrtscope predict --hypothesis "a free channel lowers the airtime of others" \
  --metric airtime.not_self --subject ap-office/radio0 --below 30 --by 24h \
  --change ap-office:wireless.radio0.channel
wrtscope grade                  # after the deadline
```

`CONFIRMED` means that the value was within the bound. It does not prove the cause.

## Let wrtscope make the change

This is off for every device. To permit it, install the separate login from
`wrtscope config acl --apply`, set `changes = "ask"` for the device, and set your own limits under
`[improve]`: `airtime_not_self_pct` for a better channel, `radio_busy_pct` to turn off 802.11b rates, `radio_retry_pct` for a narrower one,
`client_signal_dbm` for less power when a client stays on a weak AP, `refuse_weaker_than_dbm` to
refuse such a client there.

```sh
wrtscope collect --neighbors --device ap-office   # a scan disturbs clients for some seconds
wrtscope propose                # the change that the evidence supports, or why there is none
wrtscope apply <ID> --dryrun    # the calls, without sending them
wrtscope apply <ID>             # shows the change, and asks you to type the id
wrtscope apply <ID> --at 6h     # the same, but it starts 6 hours later
wrtscope changes                # what was changed, and how it ended
wrtscope undo <CHANGE>
```

The device restores its old config by itself unless wrtscope confirms the change, and wrtscope
confirms it only when the radio is on air again on the new channel.

## Optional sources

These are off until you turn them on. Without them, `check` says what it could not judge.

- Other networks: `wrtscope collect --neighbors`. Each radio leaves its channel for some seconds.
  This stopped one real ath10k radio until it was restarted. wrtscope checks each radio after its
  scan, and prints the restart command when it sends nothing.
- Latency and loss of the internet connection: set `ping = "<IPv4>"` for the device with the role
  `router`. It then sends five pings to that address for each snapshot.

Both need more permissions. `wrtscope config acl --neighbors --ping <IPv4>` prints the ACL. It
permits that one ping command and no other. PoE power (`realtek-poe`) and the signal at a roam
(DAWN or `usteer`) are read when the device has them.

## Use it with an agent

`wrtscope skills install ~/.claude/skills` writes a skill that tells an agent how to diagnose
a network with wrtscope. The skill is in [skills/wrtscope](skills/wrtscope/SKILL.md). The command
only adds files: your other skills are not touched, and a file that you changed is kept. After an
update, `--force` replaces the files of this skill, and `--dryrun` shows what would be written.
[skills/SKILL.md](skills/SKILL.md) is a one-page guide for an LLM without skills.

## What is stored, and where

Data is kept per site in `~/.local/share/wrtscope/sites/<site>/` by default:

- `snapshots/*.json.zst`: compressed snapshots
- `events/<device MAC>/<day>.jsonl`: new entries of the system log. When the day is over, the file
  is compressed and ends in `.zst`
- `collector_runs.jsonl`: one line for each collection run
- `ledger.jsonl`: predictions. Lines are added and never changed
- `changes.jsonl`: changes that wrtscope made, and how each one ended

The fingerprint key is `fingerprint.key`, in the data directory.

Wi-Fi keys are not stored as they are. wrtscope replaces each key with a keyed
fingerprint (`hmac:<hex>`) before anything is written to disk, so a changed key still
shows as a change. The same applies to other secrets, such as RADIUS and PPPoE
passwords and WireGuard keys. A password in free text, such as `password x` in
`pppd_options`, is not found. The fingerprint uses a local random key. Anyone who has
both the stored data and that key can test guesses against a weak passphrase.

Snapshots and logs still contain MAC addresses, SSIDs and IP addresses. Do not publish them, or the
`--json` output of `diff` and `history`, which includes the fingerprints.
To share test data, use `tools/redact.py` to make a redacted fixture.

## Credits

wrtscope is based on [uniscope](https://github.com/igrigorik/uniscope) by Ilya
Grigorik, which is under the MIT License. The copy of that license is in
[LICENSES/uniscope-MIT.txt](LICENSES/uniscope-MIT.txt).

## License

wrtscope is under the BSD 3-Clause License, and the code derived from uniscope is also
under the MIT License. See [LICENSE](LICENSE) and [LICENSES/](LICENSES/).
