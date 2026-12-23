//! gocompat::http::server::textproto's public reader (G-W4): Go 1.27.4's
//! `textproto.NewReader(bufio.NewReader(conn))` over any stream, as
//! goport::http1's `read_response` uses it (`ReadLine` for the status
//! line, `ReadMIMEHeader`, then the body from the same buffer). The
//! server's own head parsing is the same code, pinned by
//! http_server.json / http_server_wg.json; this checks the public entry
//! points on Go's known answers.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gocompat::http::server::textproto::{read_mime_header, Reader};
use tokio::io::AsyncWriteExt;

fn reader(input: &'static [u8]) -> Reader {
    let (a, mut b) = tokio::io::duplex(64);
    tokio::spawn(async move {
        b.write_all(input).await.unwrap();
        b.shutdown().await.unwrap();
    });
    Reader::new(Box::new(a))
}

#[tokio::test]
async fn textproto_reader_reads_a_response_head() {
    let mut r = reader(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nX-A: 1\r\n folded\r\nx-a:  2\r\n\r\nbody",
    );
    assert_eq!(&r.read_line().await.unwrap()[..], b"HTTP/1.1 200 OK");
    let h = r.read_mime_header().await.unwrap();
    assert_eq!(h.values(b"Content-Type"), &[b"text/plain".to_vec()]);
    assert_eq!(h.values(b"X-A"), &[b"1 folded".to_vec(), b"2".to_vec()]);
    let mut body = Vec::new();
    loop {
        let mut buf = [0u8; 3];
        let (n, err) = r.read(&mut buf).await;
        body.extend_from_slice(&buf[..n]);
        if let Some(e) = err {
            assert_eq!(e.text(), "EOF");
            break;
        }
    }
    assert_eq!(body, b"body");
}

#[tokio::test]
async fn textproto_reader_errors_are_gos() {
    let mut r = reader(b"HTTP/1.1 200 OK\r\nbad line\r\n\r\n");
    r.read_line().await.unwrap();
    let e = r.read_mime_header().await.unwrap_err();
    assert_eq!(
        e.text(),
        "malformed MIME header: missing colon: \"bad line\""
    );

    let mut r = reader(b" x: y\r\n\r\n");
    let e = r.read_mime_header().await.unwrap_err();
    assert_eq!(e.text(), "malformed MIME header initial line: \" x: y\"");

    // readMIMEHeader's limits: a key costs its length + 200.
    let mut r = reader(b"A: 0123456789\r\n\r\n");
    let e = read_mime_header(&mut r, 10, 100).await.unwrap_err();
    assert_eq!(e.text(), "message too large");

    let mut r = reader(b"X: 1\r\n");
    let e = r.read_mime_header().await.unwrap_err();
    assert_eq!(e.text(), "EOF");
}
