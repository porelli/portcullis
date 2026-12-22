use std::process;

fn main() {
    let exit_code = run();
    process::exit(exit_code);
}

fn run() -> i32 {
    let edge = std::env::var("PORTCULLIS_VPN_EDGE");
    if edge.is_err() || edge.as_ref().map_or(true, |s| s.is_empty()) {
        eprintln!("forwarder: PORTCULLIS_VPN_EDGE must be the wg edge's <ipv4>:<port> (the Hub sets it on a wired provider)");
        return 2;
    }

    // Later tasks will implement the full functionality
    0
}
