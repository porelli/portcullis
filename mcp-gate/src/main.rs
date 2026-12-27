//! The `mcp-gate` binary: main.go `main` (cli::run).

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    std::process::exit(mcp_gate::cli::run(&args, &mcp_gate::cli::os_env));
}
