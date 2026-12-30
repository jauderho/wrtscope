//! `wrtscope config`.

use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result};
use clap::Subcommand;
use wrtscope::action;
use wrtscope::registry::{self, Target};
use wrtscope::terminal::sanitize;

use super::{CLEAN, Ctx};

#[derive(Subcommand)]
pub(super) enum ConfigCommand {
    /// Print the path of the config file
    Path,
    /// Write a commented starter config file
    Init,
    /// Print the read-only rpcd ACL and login to install on each device
    Acl {
        /// Print only the ACL JSON
        #[arg(long)]
        json: bool,
        /// Also permit the scan of `collect --neighbors`
        #[arg(long)]
        neighbors: bool,
        /// Also permit the ping of this address, as set by `ping` in the config
        #[arg(long, value_name = "IPv4", conflicts_with = "apply")]
        ping: Option<Target>,
        /// Print the separate login that can write, for `apply` and `undo`
        #[arg(long, conflicts_with = "neighbors")]
        apply: bool,
    },
    /// Print an optional script for the device, which logs each write to /etc/config
    AuditHelper {
        /// Print only the script
        #[arg(long)]
        script: bool,
    },
}

const AUDIT_SCRIPT: &str = include_str!("wrtscope-audit.init");

const AUDIT_STEPS: &str = r"Manual steps on each device. wrtscope does not install any of them.
1. Install the package inotifywait: `apk add inotifywait`, or `opkg install inotifywait`
   before OpenWrt 25.12. Update the package lists first.
2. Put the script in /etc/init.d/wrtscope-audit and run: chmod 755 /etc/init.d/wrtscope-audit
3. Run: /etc/init.d/wrtscope-audit enable
4. Run: /etc/init.d/wrtscope-audit start
5. Test it with a file that nothing uses. These print a MODIFY and a DELETE line:
   echo > /etc/config/audit_test; rm /etc/config/audit_test; logread -e wrtscope-audit
A firmware upgrade removes the package and the script, so do this again after it. To remove
them now, run the script with stop and then with disable, delete it, and remove the package.
The log then shows when a file was written, but not by whom. When no write is logged, that
proves nothing: the helper can be stopped.
";

const STARTER: &str = r#"# wrtscope config. Passwords do not go here: set WRTSCOPE_PASSWORD or
# WRTSCOPE_PASSWORD_<NAME> (for "ap-office": WRTSCOPE_PASSWORD_AP_OFFICE).

site = "home"
# data_dir = "/path"        # default: $XDG_DATA_HOME/wrtscope or ~/.local/share/wrtscope
# timeout_s = 10            # 1 to 120
# Clients that move, such as a phone, are expected to roam. Apple Watches, and Apple devices whose signal
# shows that they move, are found without these lists.
# moving_clients = ["02:00:00:00:00:05"]  # these move too
# settled_clients = ["02:00:00:00:00:06"] # these do not, whatever the data shows

# A router can ping one address at each collect, to measure latency and loss. Add to its block
# ping = "192.0.2.1"        and install the ACL from `wrtscope config acl --ping <that address>`.

# Add one block for each device.
# [[device]]
# name = "ap-office"
# url = "https://192.0.2.2"
# role = "ap"               # router | ap | switch
# username = "wrtscope"
# uplink_port = "wan"
# tls_pin = "sha256:<64 hex digits>"   # for a self-signed certificate. Not for one that is renewed, such as from Let's Encrypt: use its name in the url
# tls_insecure = false      # no certificate check
# allow_http = false
# changes = "ask"           # never (default) | ask: `apply` can change it after your approval
# apply_username = "wrtscope-apply"

# [improve]
# airtime_not_self_pct = 40 # share of airtime used by others that you call a problem, 1 to 100
# radio_busy_pct = 50       # a 2.4 GHz radio that is busy this much is a problem, 1 to 100. For old 802.11b rates. Needs a week of data
# radio_retry_pct = 30      # retries of a radio that you call a problem, 1 to 100. The scale differs between drivers
# client_signal_dbm = -72  # a client that its AP hears weaker than this is a problem, -95 to -40
# refuse_weaker_than_dbm = -82 # an AP may refuse clients that it hears weaker than this, -90 to -75. Needs a week of data

# [thresholds]                # limits of `check`, which prints each one that is not the default
# ap_retry_pct = 20            # retry index of a device, 1 to 100
# radio_retry_pct = 20         # of a radio, 1 to 100
# client_tx_retry_pct = 20     # of a client, 1 to 100
# airtime_not_self_pct = 40    # airtime used by others, 1 to 100
# radio_busy_pct = 70          # a full channel, 50 to 100
# client_signal_dbm = -72      # a weak client, -95 to -40
# neighbor_cci_dbm = -72       # a strong network of others, -95 to -30
# band_power_delta_db = 6      # 5 GHz power above 2.4 GHz power, 0 to 20
# roam_ping_pong_count = 4     # reversals of a client in one hour, 2 to 100
# cpu_baseline_delta_pct = 25  # rise of the CPU load in points, 1 to 100
# device_temp_warn_c = 85      # 75 to 125
# mesh_min_snr_db = 20         # a weak wireless uplink, 1 to 60

# [[quiet]]                   # a finding that you know: `check` counts it, and prints it with --all
# rule = "coverage.client_signal_sustained"
# match = "02:00:00:00:00:09"  # optional: a part of the first line of the finding
# why = "the garden sensor is far away"
# until = "2027-06-30"         # optional: the last day, in UTC
"#;

const LOGIN_STEPS: &str = r"Add to /etc/config/rpcd (there is no write list):

config login
	option username 'wrtscope'
	option password '$p$wrtscope'
	list read 'wrtscope'

Manual steps on each device. wrtscope does not install any of them.
1. Install uhttpd-mod-ubus if it is missing.
2. Put the JSON above in /usr/share/rpcd/acl.d/wrtscope.json.
3. Add the login section to /etc/config/rpcd.
4. Set the password. '$p$wrtscope' uses the password of a system user named wrtscope.
   To have no system user, replace it with the hash that `uhttpd -m <password>` prints.
5. Run: /etc/init.d/rpcd restart
";

const APPLY_STEPS: &str = r"Add to /etc/config/rpcd:

config login
	option username 'wrtscope-apply'
	option password '$p$wrtscope-apply'
	list read 'wrtscope-apply'
	list write 'wrtscope-apply'

This login can change every setting in /etc/config/wireless, also the Wi-Fi password: rpcd
limits writes by file and not by option. Only wrtscope itself limits them to its own actions.
1. Put the JSON above in /usr/share/rpcd/acl.d/wrtscope-apply.json.
2. Add the login section. Use another password than for the read-only login.
3. Run: /etc/init.d/rpcd restart
4. Set changes = ask in quotes for the device in the wrtscope config.
5. Keep the password in the keychain of your computer, and give it to one command only, in
   WRTSCOPE_APPLY_PASSWORD. The scheduled job must never have it.
";

pub(super) fn run(ctx: &Ctx, out: &mut String, command: &ConfigCommand) -> Result<u8> {
    match command {
        ConfigCommand::Path => {
            let path = ctx.config_path()?;
            writeln!(out, "{}", sanitize(&path.display().to_string()))?;
        }
        ConfigCommand::Init => {
            let path = ctx.config_path()?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("cannot create {}", parent.display()))?;
            }
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut file| file.write_all(STARTER.as_bytes()))
                .with_context(|| format!("cannot create {}", path.display()))?;
            writeln!(out, "wrote {}", sanitize(&path.display().to_string()))?;
        }
        ConfigCommand::AuditHelper { script } => {
            out.push_str(AUDIT_SCRIPT);
            if !script {
                write!(out, "\n{AUDIT_STEPS}")?;
            }
        }
        ConfigCommand::Acl {
            json, apply: true, ..
        } => {
            writeln!(out, "{}", serde_json::to_string_pretty(&action::acl())?)?;
            if !json {
                write!(out, "\n{APPLY_STEPS}")?;
            }
        }
        ConfigCommand::Acl {
            json,
            neighbors,
            ping,
            ..
        } => {
            let acl = registry::acl(*neighbors, *ping);
            writeln!(out, "{}", serde_json::to_string_pretty(&acl)?)?;
            if !json {
                write!(out, "\n{LOGIN_STEPS}")?;
            }
        }
    }
    Ok(CLEAN)
}
