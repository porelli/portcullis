//! The stat watcher (`watch`) and vpndoc's `Watcher` (Go `TestWatcher`,
//! vpndoc_test.go; linkdoc's TestWatcher is Task 6).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wg::vpndoc::{Reserved, Watcher};
use wg::watch::Stamp;

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "wg-watch-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const DOC_OK: &str = r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":["example.org"],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false},
  {"id":"hs","source":"hook","label":"t","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false}],
 "devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null}]}"#;

fn test_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_794_564_000)
}

/// Go `TestWatcher` (vpndoc's): missing → err, written → doc, version 3 →
/// err.
#[tokio::test]
async fn test_watcher() {
    let dir = temp_dir("vpndoc");
    let path = dir.join("vpn.json");
    let calls: Arc<Mutex<Vec<&'static str>>> = Arc::default();
    let w = Watcher {
        path: path.clone(),
        every: Duration::from_millis(20),
    };
    let c = calls.clone();
    let task = tokio::spawn(async move {
        let reserved = Reserved::default();
        w.run(test_now, &reserved, |r| {
            c.lock()
                .unwrap()
                .push(if r.is_ok() { "doc" } else { "err" });
        })
        .await;
    });
    let wait = |want: &'static str| {
        let calls = calls.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if calls.lock().unwrap().last() == Some(&want) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("no {want:?} call (calls {:?})", calls.lock().unwrap());
        }
    };
    wait("err").await; // missing file
    std::fs::write(&path, DOC_OK).unwrap();
    wait("doc").await;
    std::fs::write(&path, r#"{"version":3}"#).unwrap();
    wait("err").await;
    task.abort();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn stamp_missing_error_and_change() {
    let dir = temp_dir("stamp");
    let path = dir.join("f");
    assert_eq!(
        Stamp::of(&path).unwrap(),
        Stamp {
            missing: true,
            ..Stamp::default()
        }
    );
    // ENOTDIR is not "missing" (Go: only ENOENT is os.ErrNotExist).
    std::fs::write(&path, "a").unwrap();
    assert!(Stamp::of(&path.join("x")).is_err());
    let a = Stamp::of(&path).unwrap();
    assert!(!a.missing && a.size == 1 && a.ino != 0);
    std::fs::write(&path, "ab").unwrap();
    let b = Stamp::of(&path).unwrap();
    assert_ne!(a, b);
    assert_eq!(b.size, 2);
    assert!(Stamp::error().is_error() && !b.is_error());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The first poll always calls back; an unchanged file never again; a
/// stat error is the size -1 stamp, once.
#[tokio::test]
async fn run_first_poll_and_changes_only() {
    let dir = temp_dir("run");
    let path = dir.join("f");
    std::fs::write(&path, "x").unwrap();
    let seen: Arc<Mutex<Vec<Stamp>>> = Arc::default();
    let s = seen.clone();
    let p = path.clone();
    let task = tokio::spawn(async move {
        wg::watch::run(&p, Duration::from_millis(10), |st| {
            s.lock().unwrap().push(*st)
        })
        .await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "unchanged file called back again"
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("g"), "x").unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    task.abort();
    let v = seen.lock().unwrap().clone();
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(!v[1].missing && !v[1].is_error());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Records every stamp `run` calls back with, polling `path` every 10 ms.
fn spawn_run(path: PathBuf) -> (Arc<Mutex<Vec<Stamp>>>, tokio::task::JoinHandle<()>) {
    let seen: Arc<Mutex<Vec<Stamp>>> = Arc::default();
    let s = seen.clone();
    let task = tokio::spawn(async move {
        wg::watch::run(&path, Duration::from_millis(10), |st| {
            s.lock().unwrap().push(*st)
        })
        .await;
    });
    (seen, task)
}

/// A stat error (ENOTDIR: the path is under a regular file) is the size -1
/// stamp through `run`: called back once, not again while it lasts, and
/// a change once the path becomes statable.
#[tokio::test]
async fn run_stat_error_is_one_change() {
    let dir = temp_dir("enotdir");
    let file = dir.join("file");
    std::fs::write(&file, "x").unwrap();
    let path = file.join("vpn.json");
    let (seen, task) = spawn_run(path.clone());
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let v = seen.lock().unwrap();
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].is_error() && v[0].size == -1 && !v[0].missing);
    }
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    std::fs::write(&path, "{}").unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    task.abort();
    let v = seen.lock().unwrap().clone();
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(!v[1].is_error() && v[1].size == 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file replaced by a rename with one of the same size is a change (a
/// new inode), as the Hub's atomic write makes it.
#[tokio::test]
async fn run_rename_replace_same_size_is_a_change() {
    let dir = temp_dir("rename");
    let path = dir.join("vpn.json");
    std::fs::write(&path, "aaaa").unwrap();
    let (seen, task) = spawn_run(path.clone());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tmp = dir.join("vpn.json.tmp");
    std::fs::write(&tmp, "bbbb").unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    task.abort();
    let v = seen.lock().unwrap().clone();
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!((v[0].size, v[1].size), (4, 4));
    assert_ne!(v[0].ino, v[1].ino, "the rename's new inode");
    std::fs::remove_dir_all(&dir).unwrap();
}
