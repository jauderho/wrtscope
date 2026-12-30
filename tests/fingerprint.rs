use std::fs;

use serde_json::{Value, json};
use wrtscope::fingerprint::Fingerprinter;

const MARK: &str = "Zq9-MARKER";

fn fp() -> Fingerprinter {
    Fingerprinter::from_key([1; 32])
}

#[test]
fn fingerprint_form_and_equality() {
    let a = fp().fingerprint("secret");
    assert_eq!(a, fp().fingerprint("secret"));
    assert_ne!(a, fp().fingerprint("secret2"));
    assert_ne!(a, Fingerprinter::from_key([2; 32]).fingerprint("secret"));
    let hex = a.strip_prefix("hmac:").unwrap();
    assert!(hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(format!("{:?}", fp()), "Fingerprinter { .. }");
}

#[test]
fn no_marker_survives() {
    let names = [
        "key",
        "key1",
        "key2",
        "key3",
        "key4",
        "psk",
        "sae",
        "password",
        "passwd",
        "pass",
        "pwd",
        "secret",
        "token",
        "pin",
        "iv",
        "shared_key",
        "private_key",
        "preshared_key",
        "wpa_psk",
        "wpa_passphrase",
        "passphrase",
        "sae_password",
        "auth_secret",
        "acct_secret",
        "dae_secret",
        "priv_key_pwd",
        "priv_key2_pwd",
        "r0kh",
        "r1kh",
        "wps_pin",
        "mesh_key",
        "wep_key",
        "community",
        "pincode",
        "apikey",
        "api_key",
        "PSK",
        "Shared-Key",
        "ppp_password_x",
        "x_secret",
        "my_token_2",
        "a_psk",
        "b_key",
        "c_pwd",
        "d_pin",
        "e_pass",
    ];
    let keep = json!({"ssid": "home", "public_key": "PUB", "pubkey": "PUB2", "host_key": "H",
        "channel": 36, "disabled": false, "list": ["a", 1, null]});
    let mut secret = serde_json::Map::new();
    for n in names {
        secret.insert(n.to_owned(), json!(MARK));
    }
    let nested: serde_json::Map<_, _> = names
        .iter()
        .map(|n| ((*n).to_owned(), json!([MARK, {"inner": [MARK]}])))
        .collect();
    let mut doc = json!({"a": [{"b": secret}], "c": {"d": nested}, "keep": keep});
    let count = fp().protect(&mut doc);
    assert_eq!(count, names.len() * 3);
    assert!(!serde_json::to_string(&doc).unwrap().contains(MARK));
    assert_eq!(doc["keep"], keep);
}

#[test]
fn numbers_booleans_empty_and_flags() {
    let mut doc = json!({"password": 12345678, "secret": true, "psk": "", "pin": null,
        "key": "2", "ft_psk_generate_local": "1", "wpa_psk": "1"});
    assert_eq!(fp().protect(&mut doc), 2);
    assert_eq!(doc["password"], fp().fingerprint("12345678"));
    assert_eq!(doc["wpa_psk"], fp().fingerprint("1"));
    assert_eq!(doc["secret"], true);
    assert_eq!(doc["psk"], "");
    assert_eq!(doc["key"], "2");
    let mut wep = json!([{"key": 1}, {"key": "5"}, {"key": "0"}]);
    assert_eq!(fp().protect(&mut wep), 1);
}

#[test]
fn fingerprints_are_not_trusted() {
    let fake = format!("hmac:{}", "0".repeat(32));
    let mut doc = json!({"key": fake});
    assert_eq!(fp().protect(&mut doc), 1);
    assert_eq!(doc["key"], fp().fingerprint(&fake));
}

#[test]
fn uci_sections_with_secret_names() {
    let mut doc = json!({"values": {
        "key": {".type": "wifi-iface", ".name": "key", ".anonymous": false, "ssid": "home", "key": MARK},
        "password": {".type": "interface", ".name": "password", "proto": "pppoe",
            "username": "u", "password": MARK},
    }});
    assert_eq!(fp().protect(&mut doc), 2);
    let v = &doc["values"];
    assert_eq!(v["key"][".type"], "wifi-iface");
    assert_eq!(v["key"]["ssid"], "home");
    assert_eq!(v["password"]["proto"], "pppoe");
    assert_eq!(v["password"]["username"], "u");
    assert!(!doc.to_string().contains(MARK));
}

#[test]
fn wireless_status_repeats_keys() {
    let mut doc = json!({"radio0": {"up": true, "interfaces": [
        {"section": "a", "config": {"ssid": "x", "key": MARK, "encryption": "psk2"}},
        {"section": "b", "config": {"ssid": "y", "key": MARK, "auth_secret": MARK}},
    ]}});
    assert_eq!(fp().protect(&mut doc), 3);
    let i = &doc["radio0"]["interfaces"];
    assert_eq!(i[0]["config"]["key"], i[1]["config"]["key"]);
    assert_eq!(i[0]["config"]["encryption"], "psk2");
    assert!(!doc.to_string().contains(MARK));
}

#[test]
fn passwords_in_urls() {
    let mut doc = json!({
        "a": format!("http://bob:{MARK}@host:8080/p?q=1"),
        "b": [format!("see ftp://u:{MARK}@h and smtp://v:p@ss{MARK}@h2")],
        "c": "http://host:80/a@b", "d": "https://user@host", "e": "http://u:@host",
        "f": "mail: a:b@c", "g": "://u:p@h",
    });
    let before = doc.clone();
    assert_eq!(fp().protect(&mut doc), 3);
    assert!(!doc.to_string().contains(MARK));
    let h = fp().fingerprint(MARK);
    assert_eq!(doc["a"], format!("http://bob:{h}@host:8080/p?q=1"));
    for name in ["c", "d", "e", "f", "g"] {
        assert_eq!(doc[name], before[name]);
    }
    let mut plain = Value::String(format!("x://u:{MARK}@h"));
    assert_eq!(fp().protect(&mut plain), 1);
}

#[test]
fn passwords_in_urls_with_raw_delimiters() {
    for raw in ["/", "?", "#"] {
        let mut doc = json!(format!("http://bob:Zq{raw}{MARK}@host/p"));
        assert_eq!(fp().protect(&mut doc), 1);
        let h = fp().fingerprint(&format!("Zq{raw}{MARK}"));
        assert_eq!(doc, format!("http://bob:{h}@host/p"));
    }
    let mut doc = json!(["http://[::1]:80/a@b", "http://h:80/a@b", "http://h/a:b@c"]);
    let before = doc.clone();
    assert_eq!(fp().protect(&mut doc), 0);
    assert_eq!(doc, before);
}

#[test]
fn secrets_in_option_lines() {
    let h = fp().fingerprint(MARK);
    for (line, want) in [
        (
            format!("wpa_passphrase={MARK}"),
            format!("wpa_passphrase={h}"),
        ),
        (
            format!(" sae_password = {MARK} "),
            format!(" sae_password ={h}"),
        ),
        (format!("wep_key0={MARK}"), format!("wep_key0={h}")),
        (format!("--password={MARK}"), format!("--password={h}")),
        (format!("é.psk={MARK}"), format!("é.psk={h}")),
        (
            format!("ssid=x\nwpa_psk={MARK}\nwmm_enabled=1"),
            format!("ssid=x\nwpa_psk={h}\nwmm_enabled=1"),
        ),
    ] {
        let mut doc = json!({"hostapd_options": [line]});
        assert_eq!(fp().protect(&mut doc), 1);
        assert_eq!(doc["hostapd_options"][0], want);
    }
    // The value has spaces and more than one `=`.
    let mut doc = json!(format!("r0kh=02:00:00:00:00:01 nas {MARK}=={MARK}"));
    assert_eq!(fp().protect(&mut doc), 1);
    assert!(!doc.to_string().contains(MARK));

    let mut doc = json!([
        "wpa_key_mgmt=SAE",
        "wpa_psk_radius=2",
        "wpa_passphrase=",
        "a=b=c",
        "=x",
        "é=x",
        "bss_transition=1"
    ]);
    let before = doc.clone();
    assert_eq!(fp().protect(&mut doc), 0);
    assert_eq!(doc, before);
}

#[test]
fn key_is_created_once_and_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub/fingerprint.key");
    let prints: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    Fingerprinter::load_or_create(&path)
                        .unwrap()
                        .fingerprint("x")
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(prints.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(fs::read(&path).unwrap().len(), 32);
    assert_eq!(fs::read_dir(dir.path().join("sub")).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join("sub")), 0o700);
    }
}

#[cfg(unix)]
#[test]
fn bad_key_files_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let set = |bytes: &[u8], mode: u32| {
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for (bytes, mode) in [
        (&[0u8; 31][..], 0o600),
        (&[0u8; 33][..], 0o600),
        (&[0u8; 32][..], 0o640),
        (&[0u8; 32][..], 0o604),
    ] {
        set(bytes, mode);
        assert!(Fingerprinter::load_or_create(&path).is_err(), "{mode:o}");
    }
    set(&[0; 32], 0o600);
    assert!(Fingerprinter::load_or_create(&path).is_ok());
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Fingerprinter::load_or_create(&link).is_err());
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
    assert!(Fingerprinter::load_or_create(&dangling).is_err());
    assert!(!dir.path().join("nowhere").exists());
    assert!(Fingerprinter::load_or_create(dir.path()).is_err());
}

#[test]
fn secrets_without_a_secret_name() {
    let token = format!("eyJhbGciOiJ9.eyJzdWIiOiJ{MARK}.c2ln_-{MARK}");
    let key = |label: &str| {
        format!("-----BEGIN {label}PRIVATE KEY-----\n{MARK}\n-----END {label}PRIVATE KEY-----")
    };
    let user = format!("{MARK}{}", "x".repeat(20));
    let h = |text: &str| fp().fingerprint(text);
    for (text, want) in [
        (key(""), h(&key(""))),
        (
            format!("a {} b", key("OPENSSH ")),
            format!("a {} b", h(&key("OPENSSH "))),
        ),
        (
            format!("x -----BEGIN RSA PRIVATE KEY-----\n{MARK}"),
            format!(
                "x {}",
                h(&format!("-----BEGIN RSA PRIVATE KEY-----\n{MARK}"))
            ),
        ),
        (
            format!("Bearer {token}, ok"),
            format!("Bearer {}, ok", h(&token)),
        ),
        (
            format!("https://{user}@host/x"),
            format!("https://{}@host/x", h(&user)),
        ),
        (
            format!("[Interface]\nPrivateKey = {MARK}\nPort = 1"),
            format!("[Interface]\nPrivateKey ={}\nPort = 1", h(MARK)),
        ),
    ] {
        let mut doc = json!([text]);
        assert_eq!(fp().protect(&mut doc), 1, "{want}");
        assert_eq!(doc[0], want);
    }
    let mut two = json!(format!("{} {token} {}", key(""), key("EC ")));
    assert_eq!(fp().protect(&mut two), 3);
    assert!(!two.to_string().contains(MARK), "{two}");
}

#[test]
fn text_that_only_looks_like_a_secret() {
    let mut doc = json!([
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
        "-----BEGIN ",
        "-----BEGIN PRIVATE KEY",
        "eyJ",
        "eyJhbGciOiJ9.eyJzdWIiOiJ9",
        "eyJhbGciOiJ9.eyJzdWIiOiJ9.",
        "eyJhbGciOiJ9.abc.def",
        "keyJhbGciOiJ9.eyJzdWIiOiJ9.c2ln",
        "https://user.name@host",
        "PublicKey = AAAA",
        "é-----BEGIN é-----é eyJé"
    ]);
    let before = doc.clone();
    assert_eq!(fp().protect(&mut doc), 0);
    assert_eq!(doc, before);
}
