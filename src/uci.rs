//! UCI sections with an identity that survives reordering.
//!
//! rpcd names an anonymous section `cfg` + position + content hash, so that name changes when
//! any earlier section is added. Such a name is never used as an identity.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// One section of a UCI package.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub kind: String,
    /// Unique in the package. The section name, or `@type[natural key]`, or `@type[index]`.
    pub key: String,
    /// The key is only a position: another section of this type can take it over.
    pub positional: bool,
    /// Options without the `.type`, `.name`, `.index` and `.anonymous` metadata.
    pub options: BTreeMap<String, Value>,
}

/// A UCI value as text: rpcd sends strings, netifd sends numbers and booleans.
#[must_use]
pub fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

/// A UCI list as text. An option that is not a list is split at spaces, as `uci` tools do.
#[must_use]
pub fn list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().filter_map(text).collect(),
        other => text(other)
            .iter()
            .flat_map(|t| t.split_whitespace())
            .map(str::to_string)
            .collect(),
    }
}

/// `None` when the text is not a UCI boolean.
#[must_use]
pub fn boolean(value: &Value) -> Option<bool> {
    match text(value)?.as_str() {
        "1" | "on" | "true" | "yes" | "enabled" => Some(true),
        "0" | "off" | "false" | "no" | "disabled" => Some(false),
        _ => None,
    }
}

/// Options that identify an anonymous section of this type. All must be present.
fn natural_key(kind: &str) -> &'static [&'static str] {
    match kind {
        "wifi-iface" => &["device", "network", "ssid"],
        "host" => &["mac"],
        "domain" => &["name", "ip"],
        "forwarding" => &["src", "dest"],
        "bridge-vlan" => &["device", "vlan"],
        "route" | "route6" => &["interface", "target"],
        "zone" | "rule" | "redirect" | "ipset" | "device" => &["name"],
        _ => &[],
    }
}

impl Section {
    /// A new value of `option` gives this section another key. Then a comparison shows a removed
    /// and an added section, and no change of the option.
    #[must_use]
    pub fn is_named_by(&self, option: &str) -> bool {
        let names = natural_key(&self.kind);
        self.key.starts_with('@')
            && names.contains(&option)
            && names
                .iter()
                .all(|n| *n == option || self.options.contains_key(*n))
    }
}

/// Sections of a `uci.get` reply, in file order. `None` when the reply has another shape.
#[must_use]
pub fn sections(reply: &Value) -> Option<Vec<Section>> {
    let values = reply.get("values")?.as_object()?;
    let mut raw = Vec::new();
    for (name, body) in values {
        let body = body.as_object()?;
        raw.push((name, body, body.get(".type")?.as_str()?));
    }
    raw.sort_by_key(|(_, body, _)| body.get(".index").and_then(Value::as_u64));

    let mut per_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, _, kind) in &raw {
        *per_kind.entry(kind).or_default() += 1;
    }
    let natural: Vec<Option<String>> = raw
        .iter()
        .map(|(_, body, kind)| {
            let anonymous = body.get(".anonymous").and_then(Value::as_bool) != Some(false);
            anonymous.then(|| {
                let options = natural_key(kind);
                let parts: Option<Vec<String>> = options
                    .iter()
                    .map(|o| body.get(*o).map(|v| list(v).join(" ")))
                    .collect();
                match parts {
                    Some(parts) if !parts.is_empty() => format!("@{kind}[{}]", parts.join(", ")),
                    _ if per_kind.get(kind) == Some(&1) => format!("@{kind}"),
                    _ => String::new(),
                }
            })
        })
        .collect();

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let out = raw
        .iter()
        .zip(&natural)
        .map(|((name, body, kind), key)| {
            let index = seen.entry(kind).or_default();
            let position = *index;
            *index += 1;
            let (key, positional) = match key {
                None => ((*name).clone(), false),
                Some(k) if !k.is_empty() && natural.iter().filter(|o| *o == key).count() == 1 => {
                    (k.clone(), false)
                }
                Some(_) => (format!("@{kind}[{position}]"), true),
            };
            Section {
                kind: (*kind).to_string(),
                key,
                positional,
                options: options(body),
            }
        })
        .collect();
    Some(out)
}

fn options(body: &Map<String, Value>) -> BTreeMap<String, Value> {
    body.iter()
        .filter(|(name, _)| !name.starts_with('.'))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn keys(reply: &Value) -> Vec<(String, bool)> {
        sections(reply)
            .unwrap()
            .into_iter()
            .map(|s| (s.key, s.positional))
            .collect()
    }

    fn anonymous(kind: &str, index: u64, options: &Value) -> Value {
        let mut body = json!({".type": kind, ".anonymous": true, ".index": index});
        body.as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        body
    }

    #[test]
    fn identities() {
        let reply = json!({"values": {
            "radio0": {".type": "wifi-device", ".anonymous": false, ".index": 0},
            "cfg01": anonymous("wifi-iface", 1, &json!({"device": "radio0", "network": ["lan", "x"], "ssid": "a"})),
            "cfg02": anonymous("rule", 2, &json!({"name": "ping"})),
            "cfg03": anonymous("rule", 3, &json!({"name": "same"})),
            "cfg04": anonymous("rule", 4, &json!({"name": "same"})),
            "cfg05": anonymous("rule", 5, &json!({"src": "wan"})),
            "cfg06": anonymous("system", 6, &json!({"hostname": "h"})),
        }});
        let want = [
            ("radio0", false),
            ("@wifi-iface[radio0, lan x, a]", false),
            ("@rule[ping]", false),
            ("@rule[1]", true),
            ("@rule[2]", true),
            ("@rule[3]", true),
            ("@system", false),
        ];
        assert_eq!(keys(&reply), want.map(|(k, p)| (k.to_string(), p)));
    }

    #[test]
    fn a_natural_key_ignores_the_position() {
        let a = anonymous("host", 0, &json!({"mac": "02:00:00:00:00:01"}));
        let b = anonymous("host", 1, &json!({"mac": "02:00:00:00:00:02"}));
        let mut swapped = (a.clone(), b.clone());
        swapped.0[".index"] = json!(1);
        swapped.1[".index"] = json!(0);
        let mut one = sections(&json!({"values": {"cfg0": a, "cfg1": b}})).unwrap();
        let mut two = sections(&json!({"values": {"cfg9": swapped.0, "cfg8": swapped.1}})).unwrap();
        one.sort_by(|x, y| x.key.cmp(&y.key));
        two.sort_by(|x, y| x.key.cmp(&y.key));
        assert_eq!(one, two);
    }

    #[test]
    fn positions_follow_the_index_and_not_the_name() {
        let first = anonymous("rule", 2, &json!({"target": "first"}));
        let second = anonymous("rule", 10, &json!({"target": "second"}));
        let all = sections(&json!({"values": {"cfg0a": second, "cfg0b": first}})).unwrap();
        assert_eq!(all[0].key, "@rule[0]");
        assert_eq!(all[0].options["target"], "first");
    }

    #[test]
    fn odd_shapes_are_refused() {
        for bad in [
            json!(null),
            json!({}),
            json!({"values": []}),
            json!({"values": {"a": 1}}),
            json!({"values": {"a": {}}}),
        ] {
            assert_eq!(sections(&bad), None, "{bad}");
        }
        assert_eq!(sections(&json!({"values": {}})), Some(Vec::new()));
    }

    #[test]
    fn value_forms() {
        assert_eq!(boolean(&json!(true)), Some(true));
        assert_eq!(boolean(&json!("0")), Some(false));
        assert_eq!(boolean(&json!(1)), Some(true));
        assert_eq!(boolean(&json!("maybe")), None);
        assert_eq!(list(&json!("a  b")), ["a", "b"]);
        assert_eq!(list(&json!(["a b", 1])), ["a b", "1"]);
        assert!(list(&json!(null)).is_empty());
    }
}
