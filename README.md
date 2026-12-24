# wrtscope

wrtscope records the state of OpenWrt devices over time, so you can see what changed
and when. It reads each device through the ubus API and stores what it reads.

**Status: early.** wrtscope records devices, shows configuration changes, and checks the
configuration, the measurements and the device logs over time. The thresholds are not
calibrated yet. Changes to devices are planned; see [docs/OPENWRT.md](docs/OPENWRT.md).

## Build

You need Rust 1.100. With `rustup`, `rust-toolchain.toml` selects and installs it.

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
wrtscope diff                   # show what changed since the snapshot before
wrtscope history                # show every recorded configuration change
wrtscope events                 # logins, roams, radar, lost links and gaps in the logs
wrtscope inspect radios         # also: devices, wlans, clients, ports
wrtscope series airtime         # also: clients, cpu, temperature, ports
wrtscope doctor                 # check the setup and collection health
```

Install the ACL on each device yourself. Collection only reads.

Exit codes: `0` nothing to report, `1` changes or a warning, `2` could not run. An `INDET`
line in `check` means that the data cannot decide, not that all is well.

## What is stored, and where

Data is kept per site in `~/.local/share/wrtscope/sites/<site>/` by default:

- `snapshots/*.json.zst`: compressed snapshots
- `events/<device MAC>/<day>.jsonl`: new entries of the system log
- `collector_runs.jsonl`: one line for each collection run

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
