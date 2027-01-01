//! The `mcp-gate` binary: main.go `main` (cli::run).

fn main() {
    // Go's syscall init raises the soft RLIMIT_NOFILE before main
    // (rlimit.go:30-47; nofile.rs): here first thing.
    mcp_gate::nofile::raise();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    std::process::exit(mcp_gate::cli::run(&args, &mcp_gate::cli::os_env));
}
