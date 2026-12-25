//! The replay fake Keycloak: a port of the (deleted) tests/enroll_diff/fake_keycloak.py
//! (`FakeKeycloak.handle` and `record`) on 127.0.0.1:KC_PORT, configured
//! from the export's scenario and step set-ups.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::http::{render, Entry, Handler, HttpFake, Out, RawReq};
use super::{latin1, parse_qsl, py_json_compact};

pub const REALM: &str = "/admin/realms/portcullis/users";
pub const TOKEN: &str = "/realms/portcullis/protocol/openid-connect/token";
pub const CLIENT_ID: &str = "portcullis-enroll";

/// `urllib.parse.unquote_plus` (through `parse_qsl`'s own decoding).
fn unquote_plus(s: &str) -> String {
    parse_qsl(&format!("x={s}"))
        .pop()
        .map(|(_, v)| v)
        .unwrap_or_default()
}

/// `credentials(req)`: (basic_auth_ok, client_secret_ok), whether the
/// Basic auth / the form client_secret was the client's fixture
/// credential; None when not sent.
pub fn credentials(req: &RawReq, kc_secret: &str) -> (Option<bool>, Option<bool>) {
    let auth = req.header("Authorization");
    let basic = auth
        .filter(|a| a.split(' ').next() == Some("Basic"))
        .map(|a| {
            let b64 = a.split_once(' ').map_or("", |(_, r)| r);
            match enroll::gocompat::base64::std_decode(b64.as_bytes()) {
                Ok(raw) => {
                    let raw = latin1(&raw);
                    match raw.split_once(':') {
                        Some((cid, sec)) => {
                            unquote_plus(cid) == CLIENT_ID && unquote_plus(sec) == kc_secret
                        }
                        None => false,
                    }
                }
                Err(_) => false,
            }
        });
    let form = if req
        .header("Content-Type")
        .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"))
    {
        let got: Vec<String> = parse_qsl(&latin1(&req.body))
            .into_iter()
            .filter(|(k, _)| k == "client_secret")
            .map(|(_, v)| v)
            .collect();
        (!got.is_empty()).then(|| got.len() == 1 && got[0] == kc_secret)
    } else {
        None
    };
    (basic, form)
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub required: Vec<String>,
}

/// `default_users()`, in its order.
pub fn default_users() -> Vec<(String, User)> {
    [("alice", 1), ("bob", 2), ("admin", 3), ("carl", 4)]
        .into_iter()
        .map(|(n, i)| {
            (
                n.to_string(),
                User {
                    id: format!("11111111-aaaa-4aaa-8aaa-00000000000{i}"),
                    required: Vec::new(),
                },
            )
        })
        .collect()
}

struct Realm {
    mode: String,
    users: Vec<(String, User)>,
    expires_in: Value,
}

pub struct ReplayKeycloak {
    pub http: HttpFake,
    realm: Arc<Mutex<Realm>>,
}

fn answer(status: u16, reason: &str, body: &str) -> Out {
    Out {
        raw: render(
            status,
            reason,
            &[("Content-Type".into(), "application/json".into())],
            body.as_bytes(),
        ),
        close: false,
        delay: 0.0,
        fault: None,
        hang: false,
    }
}

fn handle(realm: &Mutex<Realm>, req: &RawReq, kc_token: &str, kc_secret: &str) -> Out {
    let mode = realm.lock().unwrap().mode.clone();
    if mode == "down" {
        return Out {
            raw: Vec::new(),
            close: true,
            delay: 0.0,
            fault: None,
            hang: false,
        };
    }
    let (path, q) = req.target.split_once('?').unwrap_or((&req.target, ""));
    if req.method == "POST" && path == TOKEN {
        let (basic, form) = credentials(req, kc_secret);
        if !basic.or(form).unwrap_or(false) {
            // Keycloak 26's answer to a wrong or missing client credential.
            return answer(
                401,
                "Unauthorized",
                &py_json_compact(&json!({"error": "unauthorized_client",
                    "error_description": "Invalid client or Invalid client credentials"})),
            );
        }
        if mode == "token_401" {
            return answer(
                401,
                "Unauthorized",
                &py_json_compact(&json!({"error": "unauthorized_client"})),
            );
        }
        if mode == "token_500" {
            return answer(
                500,
                "Internal Server Error",
                &py_json_compact(&json!({"error": "server"})),
            );
        }
        let e = realm.lock().unwrap().expires_in.clone();
        // {"access_token", "expires_in", "token_type"} in that order.
        let body = format!(
            "{{\"access_token\":{},\"expires_in\":{},\"token_type\":\"Bearer\"}}",
            py_json_compact(&Value::String(kc_token.into())),
            py_json_compact(&e)
        );
        return answer(200, "OK", &body);
    }
    if req.header("Authorization") != Some(&format!("Bearer {kc_token}")) {
        return answer(
            401,
            "Unauthorized",
            &py_json_compact(&json!({"error": "HTTP 401 Unauthorized"})),
        );
    }
    let s = |v: &str| py_json_compact(&Value::String(v.into()));
    if req.method == "GET" && path == REALM {
        if mode == "users_500" {
            return answer(
                500,
                "Internal Server Error",
                &py_json_compact(&json!({"error": "boom"})),
            );
        }
        if mode == "null_user" {
            return answer(200, "OK", "[null]");
        }
        let name = parse_qsl(q)
            .into_iter()
            .find(|(k, _)| k == "username")
            .map(|(_, v)| v)
            .unwrap_or_default();
        let r = realm.lock().unwrap();
        return match r.users.iter().find(|(n, _)| *n == name) {
            None => answer(200, "OK", "[]"),
            Some((_, u)) => answer(
                200,
                "OK",
                &format!(
                    "[{{\"id\":{},\"username\":{},\"enabled\":true}}]",
                    s(&u.id),
                    s(&name)
                ),
            ),
        };
    }
    if let Some(uid) = path.strip_prefix(&format!("{REALM}/")) {
        let mut r = realm.lock().unwrap();
        let Some(i) = r.users.iter().position(|(_, u)| u.id == uid) else {
            return answer(
                404,
                "Not Found",
                &py_json_compact(&json!({"error": "User not found"})),
            );
        };
        if req.method == "GET" {
            let (name, u) = &r.users[i];
            let acts: Vec<String> = u.required.iter().map(|a| s(a)).collect();
            return answer(
                200,
                "OK",
                &format!(
                    "{{\"id\":{},\"username\":{},\"enabled\":true,\"requiredActions\":[{}]}}",
                    s(uid),
                    s(name),
                    acts.join(",")
                ),
            );
        }
        if req.method == "PUT" {
            if mode == "put_500" {
                return answer(
                    500,
                    "Internal Server Error",
                    &py_json_compact(&json!({"error": "boom"})),
                );
            }
            let body = if req.body.is_empty() {
                b"{}".to_vec()
            } else {
                req.body.clone()
            };
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return answer(
                    400,
                    "Bad Request",
                    &py_json_compact(&json!({"error": "bad json"})),
                );
            };
            let acts: Vec<String> = v
                .get("requiredActions")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|x| x.as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default();
            if mode == "totp_500" && acts.iter().any(|a| a == "CONFIGURE_TOTP") {
                return answer(
                    500,
                    "Internal Server Error",
                    &py_json_compact(&json!({"error": "boom"})),
                );
            }
            r.users[i].1.required = acts;
            return Out {
                raw: render(204, "No Content", &[], b""),
                close: false,
                delay: 0.0,
                fault: None,
                hang: false,
            };
        }
    }
    answer(
        404,
        "Not Found",
        &py_json_compact(&json!({"error": "not found"})),
    )
}

impl ReplayKeycloak {
    pub fn start(port: u16, kc_token: &'static str, kc_secret: &'static str) -> ReplayKeycloak {
        let realm = Arc::new(Mutex::new(Realm {
            mode: "ok".into(),
            users: default_users(),
            expires_in: json!(300),
        }));
        let r = realm.clone();
        let h: Handler = Arc::new(move |req| handle(&r, req, kc_token, kc_secret));
        ReplayKeycloak {
            http: HttpFake::start(port, h),
            realm,
        }
    }

    /// `FakeKeycloak.configure(kc.get("mode", "ok"), users=kc.get("users"),
    /// expires_in=kc.get("expires_in", 300), keep_users=…)` of a set-up's
    /// `keycloak`; `keep_users` (a step's reconfiguration without "users"):
    /// the users' required actions so far stay.
    pub fn configure(&self, kc: &Value, keep_users: bool) {
        let mode = kc.get("mode").and_then(Value::as_str).unwrap_or("ok");
        let users = match kc.get("users") {
            Some(Value::Object(m)) => m
                .iter()
                .map(|(n, u)| {
                    (
                        n.clone(),
                        User {
                            id: u["id"].as_str().unwrap_or_default().to_string(),
                            required: u
                                .get("requiredActions")
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .map(|x| x.as_str().unwrap_or_default().to_string())
                                        .collect()
                                })
                                .unwrap_or_default(),
                        },
                    )
                })
                .collect(),
            _ => default_users(),
        };
        let mut r = self.realm.lock().unwrap();
        r.mode = mode.to_string();
        if !keep_users {
            r.users = users;
        }
        r.expires_in = kc.get("expires_in").cloned().unwrap_or(json!(300));
    }
}

/// `record(entry)` (before run.py binds its target and body).
pub fn record(e: &Entry, kc_token: &str, kc_secret: &str) -> BTreeMap<&'static str, Value> {
    let req = &e.req;
    let (basic, form) = credentials(req, kc_secret);
    let auth = req.header("Authorization");
    let scheme = auth.map(|a| a.split(' ').next().unwrap_or("").to_string());
    let ct = req.header("Content-Type");
    let body = if ct.is_some_and(|c| c.starts_with("application/x-www-form-urlencoded")) {
        parse_qsl(&latin1(&req.body))
            .into_iter()
            .map(|(k, v)| {
                let v = if k == "client_secret" {
                    "<present>".to_string()
                } else {
                    v
                };
                format!("{k}={v}")
            })
            .collect::<Vec<_>>()
            .join("&")
    } else {
        String::from_utf8_lossy(&req.body).into_owned()
    };
    let status = if e.resp.is_empty() {
        Value::Null
    } else {
        let line = latin1(&e.resp);
        Value::String(line.split(' ').nth(1).unwrap_or("").to_string())
    };
    BTreeMap::from([
        ("conn", json!(e.conn)),
        ("method", json!(req.method)),
        ("target", json!(req.target)),
        ("auth", json!(scheme)),
        (
            "auth_ok",
            json!(auth == Some(format!("Bearer {kc_token}").as_str()) || basic == Some(true)),
        ),
        ("basic_auth_ok", json!(basic)),
        ("client_secret_ok", json!(form)),
        (
            "headers",
            json!(req
                .headers
                .iter()
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>()),
        ),
        ("content_type", json!(ct)),
        ("body", json!(body)),
        ("status", status),
    ])
}
