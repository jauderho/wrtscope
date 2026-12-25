//! How the access points hear each client, from the steering daemon of a device.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::radio::{Missing, reply};
use crate::record::DeviceSnapshot;
use crate::registry::Source;
use crate::types::Mac;

/// The signal of one client by the BSSID that heard it.
type Levels = BTreeMap<Mac, i64>;

/// What one device knows about who hears whom.
pub(crate) struct HearingMap {
    ssids: BTreeMap<String, BTreeMap<Mac, Levels>>,
    /// An empty DAWN map says that no client is there. An empty reply of usteer says that it
    /// knows no other access point.
    usteer: bool,
}

impl HearingMap {
    /// DAWN if it replied, else usteer. `Err` says why there is nothing.
    pub(crate) fn of(device: &DeviceSnapshot) -> Result<Self, String> {
        let dawn = Source::DawnHearingMap;
        let why = match reply(device, &dawn) {
            Ok(body) => return Self::dawn(body).ok_or_else(|| unexpected(&dawn)),
            Err(Missing::Unknown(why)) => Some(why),
            Err(Missing::Absent) => None,
        };
        let clients = match reply(device, &Source::UsteerClients) {
            Ok(clients) => clients,
            Err(Missing::Unknown(other)) => return Err(why.unwrap_or(other)),
            Err(Missing::Absent) => {
                return Err(why.unwrap_or_else(|| "needs DAWN or usteer".to_string()));
            }
        };
        let remote = Source::UsteerRemoteInfo;
        let nodes = reply(device, &remote).map_err(|missing| match missing {
            Missing::Unknown(why) => why,
            Missing::Absent => format!("{} is absent", remote.name()),
        })?;
        Self::usteer(clients, nodes)
    }

    /// `{SSID: {client: {BSSID: {"signal": dBm}}}}`. It can spell one MAC in upper and lower case.
    fn dawn(body: &Value) -> Option<Self> {
        let mut ssids: BTreeMap<String, BTreeMap<Mac, Levels>> = BTreeMap::new();
        for (ssid, clients) in body.as_object()? {
            let known = ssids.entry(ssid.clone()).or_default();
            for (client, aps) in clients.as_object().into_iter().flatten() {
                let (Ok(client), Some(aps)) = (Mac::parse(client), aps.as_object()) else {
                    continue;
                };
                for (bssid, body) in aps {
                    if let Ok(bssid) = Mac::parse(bssid) {
                        add(known, &client, bssid, body);
                    }
                }
            }
        }
        Some(Self {
            ssids,
            usteer: false,
        })
    }

    /// `clients` is `{client: {node: {"signal": dBm}}}` and names no BSSID. `nodes` has the BSSID
    /// and the SSID of the nodes of other devices, by the same names.
    fn usteer(clients: &Value, nodes: &Value) -> Result<Self, String> {
        let map = |source: Source, body: &Value| {
            body.as_object().cloned().ok_or_else(|| unexpected(&source))
        };
        let clients = map(Source::UsteerClients, clients)?;
        let nodes: BTreeMap<String, (String, Mac)> = map(Source::UsteerRemoteInfo, nodes)?
            .into_iter()
            .filter_map(|(name, node)| {
                let bssid = Mac::parse(node.get("bssid")?.as_str()?).ok()?;
                Some((name, (node.get("ssid")?.as_str()?.to_string(), bssid)))
            })
            .collect();
        let mut ssids: BTreeMap<String, BTreeMap<Mac, Levels>> = nodes
            .values()
            .map(|(ssid, _)| (ssid.clone(), BTreeMap::new()))
            .collect();
        for (client, heard) in &clients {
            let (Ok(client), Some(heard)) = (Mac::parse(client), heard.as_object()) else {
                continue;
            };
            for (node, body) in heard {
                if let Some((ssid, bssid)) = nodes.get(node) {
                    let known = ssids.entry(ssid.clone()).or_default();
                    add(known, &client, bssid.clone(), body);
                }
            }
        }
        Ok(Self {
            ssids,
            usteer: true,
        })
    }

    /// Why the data says nothing about the clients of an AP with these SSIDs. Without this,
    /// another spelling of the names would look like a healthy network.
    pub(crate) fn gap<'a>(&self, mut names: impl Iterator<Item = &'a String>) -> Option<&str> {
        if self.ssids.is_empty() {
            return self.usteer.then_some("usteer knows no other access point");
        }
        (!names.any(|n| self.ssids.contains_key(n)))
            .then_some("the steering data has none of the SSIDs of this device")
    }

    /// The strongest signal at which each other device heard this client on the SSID that it uses.
    /// The client cannot roam to another SSID, and another SSID is often another band.
    pub(crate) fn elsewhere(
        &self,
        ssid: &str,
        client: &Mac,
        own: usize,
        owners: &BTreeMap<Mac, Option<usize>>,
    ) -> BTreeMap<usize, i64> {
        let mut best: BTreeMap<usize, i64> = BTreeMap::new();
        let levels = self.ssids.get(ssid).and_then(|c| c.get(client));
        for (bssid, signal) in levels.into_iter().flatten() {
            if let Some(owner) = owners.get(bssid).copied().flatten()
                && owner != own
            {
                let known = best.entry(owner).or_insert(*signal);
                *known = (*known).max(*signal);
            }
        }
        best
    }
}

fn unexpected(source: &Source) -> String {
    format!("{}: unexpected shape", source.name())
}

/// The strongest level counts. usteer writes 255 for "no signal", so only negative values are
/// levels.
fn add(clients: &mut BTreeMap<Mac, Levels>, client: &Mac, bssid: Mac, body: &Value) {
    let signal = body.get("signal").and_then(Value::as_i64);
    if let Some(signal) = signal.filter(|s| *s < 0) {
        let levels = clients.entry(client.clone()).or_default();
        let known = levels.entry(bssid).or_insert(signal);
        *known = signal.max(*known);
    }
}
