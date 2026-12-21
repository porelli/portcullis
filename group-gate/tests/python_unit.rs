//! Python unit tests whose inputs no oracle file holds, ported one to one
//! (the other unit-level tests map to the oracle suites: PORTING.md's test
//! mapping).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use group_gate::paths::signin_path;
use group_gate::policy::validate_policy_doc;
use group_gate::pyjson::py_json_loads;
use group_gate::vpn::{core_class, CoreClass};

const BASE: &str = r#"{
  "version": 7,
  "methods": ["passkey_device", "passkey_synced", "security_key", "yubikey_cert"],
  "templates": {"standard": {"op": "any", "items": [{"op": "any", "items": ["passkey_synced", "passkey_device", "security_key"]}, {"op": "any", "items": ["yubikey_cert"]}]},
                "strong": {"op": "any", "items": ["security_key", "yubikey_cert"]}},
  "default": "standard",
  "hosts": {},
  "core": {"directory.example.com": "standard", "hub.example.com": "strong", "metrics.example.com": "standard",
           "people.example.com": "strong", "example.com": "standard", "traefik.example.com": "standard"},
  "people": {},
  "add_stronger": false,
  "vpn": {"hosts": VPN_HOSTS, "server_mode": false, "admin_only": false, "public_enrol": true, "devices_file": "vpn.json"}
}"#;

/// VpnTest.test_core_hosts_never_vpn_host_keys: a core host is never a
/// VPN-only host key (the whole policy is refused).
#[test]
fn core_hosts_never_vpn_host_keys() {
    let ok = py_json_loads(&BASE.replace("VPN_HOSTS", "{}")).unwrap();
    assert!(validate_policy_doc(&ok, "example.com").is_ok());
    let doc = py_json_loads(&BASE.replace(
        "VPN_HOSTS",
        r#"{"hub.example.com": {"via": ["*"], "public_links": false}}"#,
    ))
    .unwrap();
    assert!(validate_policy_doc(&doc, "example.com").is_err());
}

/// PathGroupsTest.test_cut_candidate_keeps_signin_and_vpn_paths.
#[test]
fn cut_candidate_keeps_signin_and_vpn_paths() {
    let people = |p: &str| signin_path("example.com", "people.example.com", p, false);
    assert!(people("/static/what%3F.js"));
    assert!(!people("/signin%3F"));
    assert!(!people("/static%3F/x"));
    assert_eq!(
        core_class("example.com", "people.example.com", Some("/vpn/x%3Fy")),
        Some(CoreClass::Enrol)
    );
    assert_eq!(
        core_class("example.com", "people.example.com", Some("/vpn%3F/x")),
        Some(CoreClass::Core)
    );
}
