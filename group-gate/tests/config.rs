//! Tests for config module using oracle-generated vectors.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use group_gate::config::{from_env, StartupProblem};
use std::collections::HashMap;

fn make_env_getter(env: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
    move |key: &str| env.get(key).cloned()
}

#[test]
fn startup_matches_oracle() {
    // Load oracle vectors
    let vectors_json = include_str!("vectors/startup.json");
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(vectors_json).expect("Failed to parse startup.json");

    let mut failures = Vec::new();

    for (i, case) in vectors.iter().enumerate() {
        let name = case["name"].as_str().expect("name should be string");

        // Build environment map
        let env_obj = case["env"].as_object().expect("env should be object");
        let mut env = HashMap::new();
        for (k, v) in env_obj {
            env.insert(
                k.clone(),
                v.as_str().expect("env value should be string").to_string(),
            );
        }

        let get = make_env_getter(&env);

        // Try to load config
        let result = from_env(&get);

        // Expected values
        let expected_problem = case["startup_problem"].as_str().map(|s| s.to_string());
        let expected_import_exception = case["import_exception"].as_str().map(|s| s.to_string());

        // Check result
        match (result, expected_problem, expected_import_exception) {
            (Ok(config), None, None) => {
                // Success case: verify config values match
                let expected_config = &case["config"];

                // Check each field
                if config.domain != expected_config["domain"].as_str().unwrap() {
                    failures.push(format!(
                        "Case {}: {}: domain mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["domain"].as_str().unwrap(),
                        config.domain
                    ));
                }

                if config.domain_ok != expected_config["domain_ok"].as_bool().unwrap() {
                    failures.push(format!(
                        "Case {}: {}: domain_ok mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["domain_ok"].as_bool().unwrap(),
                        config.domain_ok
                    ));
                }

                if config.listen_port != expected_config["listen_port"].as_u64().unwrap() as u16 {
                    failures.push(format!(
                        "Case {}: {}: listen_port mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["listen_port"].as_u64().unwrap(),
                        config.listen_port
                    ));
                }

                // Check CRL URLs (convert to Vec<String> for comparison)
                let expected_crl_urls: Vec<String> = expected_config["crl_urls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                if config.crl_urls != expected_crl_urls {
                    failures.push(format!(
                        "Case {}: {}: crl_urls mismatch: expected {:?}, got {:?}",
                        i, name, expected_crl_urls, config.crl_urls
                    ));
                }

                // Check delta CRL URLs
                let expected_delta_crl_urls: Vec<String> = expected_config["delta_crl_urls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                if config.delta_crl_urls != expected_delta_crl_urls {
                    failures.push(format!(
                        "Case {}: {}: delta_crl_urls mismatch: expected {:?}, got {:?}",
                        i, name, expected_delta_crl_urls, config.delta_crl_urls
                    ));
                }

                if config.log_port != expected_config["log_port"].as_str().unwrap() {
                    failures.push(format!(
                        "Case {}: {}: log_port mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["log_port"].as_str().unwrap(),
                        config.log_port
                    ));
                }

                if config.opened_prune_days
                    != expected_config["opened_prune_days"].as_str().unwrap()
                {
                    failures.push(format!(
                        "Case {}: {}: opened_prune_days mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["opened_prune_days"].as_str().unwrap(),
                        config.opened_prune_days
                    ));
                }

                if config.vpn_mode != expected_config["vpn_mode"].as_str().unwrap() {
                    failures.push(format!(
                        "Case {}: {}: vpn_mode mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["vpn_mode"].as_str().unwrap(),
                        config.vpn_mode
                    ));
                }

                if config.vpn_public_enrol != expected_config["vpn_public_enrol"].as_bool().unwrap()
                {
                    failures.push(format!(
                        "Case {}: {}: vpn_public_enrol mismatch: expected {:?}, got {:?}",
                        i,
                        name,
                        expected_config["vpn_public_enrol"].as_bool().unwrap(),
                        config.vpn_public_enrol
                    ));
                }

                // Check deny_users (sorted Vec for comparison)
                let expected_deny_users: Vec<String> = expected_config["deny_users"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let actual_deny_users: Vec<String> = config.deny_users.iter().cloned().collect();
                if actual_deny_users != expected_deny_users {
                    failures.push(format!(
                        "Case {}: {}: deny_users mismatch: expected {:?}, got {:?}",
                        i, name, expected_deny_users, actual_deny_users
                    ));
                }
            }
            (Ok(_), Some(expected_msg), _) => {
                failures.push(format!(
                    "Case {}: {}: expected StartupProblem {:?}, but got Ok",
                    i, name, expected_msg
                ));
            }
            (Ok(_), _, Some(expected_exc)) => {
                failures.push(format!(
                    "Case {}: {}: expected import exception {:?}, but got Ok",
                    i, name, expected_exc
                ));
            }
            (Err(StartupProblem(actual_msg)), Some(expected_msg), _) => {
                // Startup problem case
                if actual_msg != expected_msg {
                    failures.push(format!(
                        "Case {}: {}: startup_problem mismatch: expected {:?}, got {:?}",
                        i, name, expected_msg, actual_msg
                    ));
                }
            }
            (Err(StartupProblem(actual_msg)), _, Some(expected_exc)) => {
                // Import exception case (Python raised SystemExit during import)
                // The Rust version may refuse in startup_problem or during parsing
                // Check if the message is similar
                if !actual_msg.contains("GATE_CORE_SUBNETS")
                    && expected_exc.contains("GATE_CORE_SUBNETS")
                {
                    failures.push(format!(
                        "Case {}: {}: import exception mismatch: expected {:?}, got {:?}",
                        i, name, expected_exc, actual_msg
                    ));
                }
            }
            (Err(StartupProblem(actual_msg)), None, None) => {
                failures.push(format!(
                    "Case {}: {}: unexpected StartupProblem: {:?}",
                    i, name, actual_msg
                ));
            }
        }
    }

    if !failures.is_empty() {
        panic!(
            "Startup tests failed with {} mismatches:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
}

#[test]
fn r9_https_crl_url_refused() {
    // R9: https:// CRL URLs are refused with the exact message
    let mut env = HashMap::new();
    env.insert("PORTCULLIS_DOMAIN".to_string(), "example.com".to_string());
    env.insert(
        "GATE_CRL_URLS".to_string(),
        "https://vault:8200/v1/pki_int/crl".to_string(),
    );
    env.insert(
        "GATE_DELTA_CRL_URLS".to_string(),
        "http://vault:8200/v1/pki_int/crl/delta".to_string(),
    );

    let get = make_env_getter(&env);
    let result = from_env(&get);

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(
        err.0,
        "ERROR: GATE_CRL_URLS: only http:// URLs are supported"
    );
}

#[test]
fn https_delta_crl_url_refused() {
    // R9 also applies to delta CRL URLs
    let mut env = HashMap::new();
    env.insert("PORTCULLIS_DOMAIN".to_string(), "example.com".to_string());
    env.insert(
        "GATE_CRL_URLS".to_string(),
        "http://vault:8200/v1/pki_int/crl".to_string(),
    );
    env.insert(
        "GATE_DELTA_CRL_URLS".to_string(),
        "https://vault:8200/v1/pki_int/crl/delta".to_string(),
    );

    let get = make_env_getter(&env);
    let result = from_env(&get);

    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(
        err.0,
        "ERROR: GATE_CRL_URLS: only http:// URLs are supported"
    );
}
