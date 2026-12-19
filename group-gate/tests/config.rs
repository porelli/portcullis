//! Config::from_env against the oracle's start-up vectors (tests/vectors/startup.json).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use group_gate::config::{Config, ConfigError, ImportError, StartupProblem, R9_TEXT};
use group_gate::pyfmt::py_float_repr;
use serde_json::Value;
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn load(env: &HashMap<String, OsString>) -> Result<Config, ConfigError> {
    let names: Vec<OsString> = env.keys().map(OsString::from).collect();
    Config::from_env(&|name| env.get(name).cloned(), &names)
}

fn env_of(case: &Value) -> HashMap<String, OsString> {
    case["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), OsString::from(v.as_str().unwrap())))
        .collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

/// Every field of `config` against Python's parsed values. The
/// destructuring has no `..`: a new field fails to compile until compared.
fn compare_config(name: &str, config: Config, py: &Value) {
    let Config {
        listen_port,
        policy_file,
        map_file,
        domain,
        revoked_file,
        crl_urls,
        delta_crl_urls,
        yubikey_ca_file,
        browser_ca_file,
        opened_dir,
        opened_gid,
        log_port,
        opened_prune_days,
        crl_refresh_seconds,
        crl_state_file,
        deny_users,
        gate_map,
        vpn_reserved,
        vpn_mode,
        vpn_public_enrol,
        attributes_file,
        vpn_file,
        impersonation_file,
        portal_file,
        shadow_upstream,
    } = config;
    assert_eq!(shadow_upstream, None, "{name}: shadow_upstream");
    assert_eq!(
        portal_file,
        py["portal_file"].as_str().unwrap(),
        "{name}: portal_file"
    );
    let s = |k: &str| py[k].as_str().unwrap().to_string();
    assert_eq!(
        crl_state_file,
        s("crl_state_file"),
        "{name}: crl_state_file"
    );
    assert_eq!(
        attributes_file,
        s("attributes_file"),
        "{name}: attributes_file"
    );
    assert_eq!(vpn_file, s("vpn_file"), "{name}: vpn_file");
    assert_eq!(
        impersonation_file,
        s("impersonation_file"),
        "{name}: impersonation_file"
    );
    assert_eq!(py["domain_ok"], Value::Bool(true), "{name}: domain_ok");
    assert_eq!(
        u64::from(listen_port),
        py["listen_port"].as_u64().unwrap(),
        "{name}: listen_port"
    );
    assert_eq!(policy_file, s("policy_file"), "{name}: policy_file");
    assert_eq!(map_file, s("map_file"), "{name}: map_file");
    assert_eq!(domain, s("domain"), "{name}: domain");
    assert_eq!(revoked_file, s("revoked_file"), "{name}: revoked_file");
    assert_eq!(crl_urls, strings(&py["crl_urls"]), "{name}: crl_urls");
    assert_eq!(
        delta_crl_urls,
        strings(&py["delta_crl_urls"]),
        "{name}: delta_crl_urls"
    );
    assert_eq!(
        yubikey_ca_file,
        s("yubikey_ca_file"),
        "{name}: yubikey_ca_file"
    );
    assert_eq!(
        browser_ca_file,
        s("browser_ca_file"),
        "{name}: browser_ca_file"
    );
    assert_eq!(opened_dir, s("opened_dir"), "{name}: opened_dir");
    assert_eq!(
        u64::from(opened_gid),
        py["opened_gid"].as_u64().unwrap(),
        "{name}: opened_gid"
    );
    assert_eq!(log_port, s("log_port"), "{name}: log_port");
    assert_eq!(
        opened_prune_days,
        s("opened_prune_days"),
        "{name}: opened_prune_days"
    );
    assert_eq!(
        py_float_repr(crl_refresh_seconds),
        s("crl_refresh_seconds"),
        "{name}: crl_refresh_seconds"
    );
    // Python sorted() by code point = BTreeSet's UTF-8 byte order.
    assert_eq!(
        deny_users.into_iter().collect::<Vec<_>>(),
        strings(&py["deny_users"]),
        "{name}: deny_users"
    );
    assert_eq!(
        vpn_reserved
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>(),
        strings(&py["vpn_reserved"]),
        "{name}: vpn_reserved"
    );
    assert_eq!(gate_map, s("gate_map"), "{name}: gate_map");
    assert_eq!(vpn_mode.as_str(), s("vpn_mode"), "{name}: vpn_mode");
    assert_eq!(
        Value::Bool(vpn_public_enrol),
        py["vpn_public_enrol"],
        "{name}: vpn_public_enrol"
    );
}

#[test]
fn startup_matches_oracle() {
    let doc: Value = serde_json::from_str(include_str!("vectors/startup.json")).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 200, "{} cases", cases.len());
    let mut kinds: HashMap<String, usize> = HashMap::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let py = &case["python"];
        let rust = &case["rust"];
        let want = rust["outcome"].as_str().unwrap();
        *kinds
            .entry(format!("{}->{}", py["outcome"].as_str().unwrap(), want))
            .or_default() += 1;
        // A Rust answer differs from Python's only where the vector records why.
        let same = match (py["outcome"].as_str().unwrap(), want) {
            ("ok", "ok") | ("startup_problem", "startup") => py["text"] == rust["text"],
            ("system_exit", "import") => py["text"] == rust["text"],
            _ => false,
        };
        assert_eq!(
            same,
            case["difference"].is_null(),
            "{name}: difference marker"
        );

        let got = load(&env_of(case));
        match (want, got) {
            ("ok", Ok(config)) => compare_config(name, config, &py["config"]),
            ("startup", Err(ConfigError::Startup(StartupProblem(text)))) => {
                assert_eq!(text, rust["text"].as_str().unwrap(), "{name}")
            }
            ("import", Err(ConfigError::Import(ImportError(text)))) => {
                assert_eq!(text, rust["text"].as_str().unwrap(), "{name}")
            }
            (want, got) => panic!("{name}: want {want}, got {got:?}"),
        }
    }
    // Every outcome pair is present (the generator didn't lose a class).
    for k in [
        "ok->ok",
        "ok->import",
        "startup_problem->startup",
        "system_exit->import",
        "traceback->import",
    ] {
        assert!(kinds.contains_key(k), "no {k} vector: {kinds:?}");
    }
}

#[test]
fn r9_https_crl_url_refused() {
    let mut env = HashMap::new();
    env.insert(
        "PORTCULLIS_DOMAIN".to_string(),
        OsString::from("example.com"),
    );
    env.insert(
        "GATE_CRL_URLS".to_string(),
        OsString::from("https://vault:8200/v1/pki_int/crl"),
    );
    assert_eq!(
        load(&env),
        Err(ConfigError::Import(ImportError(R9_TEXT.to_string())))
    );
    assert_eq!(
        R9_TEXT,
        "ERROR: GATE_CRL_URLS: only http:// URLs are supported"
    );
}

/// Ruling (CRL fetch) (a): Python's urllib would fetch the CRLs through a
/// proxy from the environment; this gate can't, so it refuses to start.
/// The value is never printed (a proxy URL can carry a password).
#[test]
fn proxy_environment_refused() {
    for name in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        let mut env = HashMap::new();
        env.insert(
            "PORTCULLIS_DOMAIN".to_string(),
            OsString::from("example.com"),
        );
        env.insert(
            name.to_string(),
            OsString::from("http://user:secret@proxy:3128"),
        );
        let got = load(&env);
        assert_eq!(
            got,
            Err(ConfigError::Import(ImportError(format!(
                "ERROR: {name}: is set, but group-gate fetches its CRLs without a proxy (Python's urllib would use it): unset it"
            )))),
            "{name}"
        );
        // Not UTF-8: refused the same way (never decoded).
        env.insert(name.to_string(), OsString::from_vec(b"\xff".to_vec()));
        assert!(load(&env).is_err(), "{name}");
        // Empty: urllib ignores it, so does this gate.
        env.insert(name.to_string(), OsString::new());
        assert!(load(&env).is_ok(), "{name}");
    }
    // After every Python check: a Python refusal keeps Python's text.
    let mut env = HashMap::new();
    env.insert("HTTP_PROXY".to_string(), OsString::from("http://p:1"));
    assert!(matches!(load(&env), Err(ConfigError::Startup(_))));
}

/// Fix round 2: urllib's `getproxies_environment` matches the names
/// case-insensitively (`name[-6] == "_" and name[-5:].lower() == "proxy"`,
/// the scheme `name[:-6].lower()`), so every case mix of http / https /
/// all `_proxy` refuses; other schemes and `no_proxy` don't matter here.
#[test]
fn proxy_names_in_any_case_refused() {
    for name in ["Http_Proxy", "hTTPS_pROXY", "All_proxy", "http_PROXY"] {
        let mut env = HashMap::new();
        env.insert(
            "PORTCULLIS_DOMAIN".to_string(),
            OsString::from("example.com"),
        );
        env.insert(name.to_string(), OsString::from("http://proxy:3128"));
        assert_eq!(
            load(&env),
            Err(ConfigError::Import(ImportError(format!(
                "ERROR: {name}: is set, but group-gate fetches its CRLs without a proxy (Python's urllib would use it): unset it"
            )))),
            "{name}"
        );
    }
    for name in [
        "ftp_proxy",
        "NO_PROXY",
        "no_proxy",
        "http-proxy",
        "httpproxy",
        "_proxy",
    ] {
        let mut env = HashMap::new();
        env.insert(
            "PORTCULLIS_DOMAIN".to_string(),
            OsString::from("example.com"),
        );
        env.insert(name.to_string(), OsString::from("http://proxy:3128"));
        assert!(load(&env).is_ok(), "{name}");
    }
}

/// Every variable config reads, in read order.
const READ_VARS: [&str; 25] = [
    "GATE_PORT",
    "GATE_POLICY_FILE",
    "GATE_MAP_FILE",
    "PORTCULLIS_DOMAIN",
    "GATE_REVOKED_FILE",
    "GATE_CRL_URLS",
    "GATE_DELTA_CRL_URLS",
    "GATE_YUBIKEY_CA_FILE",
    "GATE_BROWSER_CA_FILE",
    "GATE_OPENED_DIR",
    "GATE_OPENED_GID",
    "GATE_LOG_PORT",
    "GATE_OPENED_PRUNE_DAYS",
    "GATE_CRL_REFRESH_SECONDS",
    "GATE_DENY_USERS",
    "GATE_ATTRIBUTES_FILE",
    "GATE_VPN_FILE",
    "GATE_CORE_SUBNETS",
    "GATE_VPN_MODE",
    "GATE_VPN_PUBLIC_ENROL",
    "GATE_IMPERSONATION_FILE",
    "GATE_PORTAL_FILE",
    "GATE_CRL_URL",
    "GATE_DELTA_CRL_URL",
    "GATE_MAP",
];

#[test]
fn non_utf8_value_refuses_to_start() {
    for name in READ_VARS {
        let mut env = HashMap::new();
        env.insert(
            "PORTCULLIS_DOMAIN".to_string(),
            OsString::from("example.com"),
        );
        // A lone surrogate under surrogateescape: Python would carry '\udcff'.
        env.insert(name.to_string(), OsString::from_vec(b"ok\xff".to_vec()));
        assert_eq!(
            load(&env),
            Err(ConfigError::Import(ImportError(format!(
                "ERROR: {name}: value is not valid UTF-8"
            )))),
            "{name}"
        );
    }
    // Refused at the read, in read order: the first bad variable wins.
    let mut env = HashMap::new();
    env.insert(
        "PORTCULLIS_DOMAIN".to_string(),
        OsString::from_vec(vec![0xc3]),
    );
    env.insert("GATE_OPENED_GID".to_string(), OsString::from("x"));
    assert_eq!(
        load(&env),
        Err(ConfigError::Import(ImportError(
            "ERROR: PORTCULLIS_DOMAIN: value is not valid UTF-8".to_string()
        )))
    );
}

#[test]
fn only_domain_gives_python_defaults() {
    let mut env = HashMap::new();
    env.insert(
        "PORTCULLIS_DOMAIN".to_string(),
        OsString::from("example.com"),
    );
    let c = load(&env).unwrap();
    assert_eq!(c.listen_port, 8080);
    assert_eq!(c.opened_gid, 10001);
    assert_eq!(c.crl_refresh_seconds, 60.0);
    assert_eq!(c.log_port_number(), None);
    assert_eq!(c.opened_prune_days_number(), None);
    assert!(c.deny_users.contains("portcullis-hub") && c.deny_users.len() == 1);
    assert!(c.crl_urls.is_empty() && c.delta_crl_urls.is_empty());
    env.insert("GATE_LOG_PORT".to_string(), OsString::from(" 08091 "));
    env.insert("GATE_OPENED_PRUNE_DAYS".to_string(), OsString::from("007"));
    let c = load(&env).unwrap();
    assert_eq!(
        (c.log_port.as_str(), c.log_port_number()),
        ("08091", Some(8091))
    );
    assert_eq!(c.opened_prune_days_number(), Some(7));
}
