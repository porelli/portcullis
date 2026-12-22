//! splice — main.go `splice` (F7): two tasks, each copying one direction
//! until EOF or any error (`io.Copy`), then `CloseWrite` on its
//! destination (shutdown(SHUT_WR), errors ignored); once both have ended,
//! both connections are closed, `a` first. No timeouts; one read buffer
//! per direction (Go's `io.Copy` buffer, 32 KiB: io.go `copyBuffer`).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use crate::forward::write_all;

/// io.go `copyBuffer`'s default size.
const BUF: usize = 32 * 1024;

/// main.go `splice(a, b)`.
pub(crate) async fn splice(a: TcpStream, b: TcpStream) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    // `go cp(a, b)`; `go cp(b, a)`; `wg.Wait()`.
    let to_a = tokio::spawn(cp(aw, br));
    let to_b = tokio::spawn(cp(bw, ar));
    let to_a = to_a.await;
    let to_b = to_b.await;
    // `a.Close(); b.Close()`. A task that didn't finish (the runtime is
    // going away) has dropped its halves already.
    if let Ok((aw, br)) = to_a {
        if let Ok((bw, ar)) = to_b {
            drop((ar, aw));
            drop((br, bw));
        }
    }
}

/// main.go's `cp(dst, src)`: `io.Copy(dst, src)`, then `CloseWrite`.
/// The halves are handed back so the sockets close only after both
/// directions ended.
async fn cp(mut dst: OwnedWriteHalf, mut src: OwnedReadHalf) -> (OwnedWriteHalf, OwnedReadHalf) {
    copy(&mut src, &mut dst).await;
    let _ = dst.shutdown().await;
    (dst, src)
}

/// `io.Copy`: read, write it all, until EOF or the first read or write
/// error; EINTR is retried as Go's poller does (`ignoringEINTRIO`).
async fn copy(src: &mut OwnedReadHalf, dst: &mut OwnedWriteHalf) {
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match src.read(&mut buf).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let Some(chunk) = buf.get(..n) else {
            return;
        };
        if write_all(dst, chunk).await.is_err() {
            return;
        }
    }
}
