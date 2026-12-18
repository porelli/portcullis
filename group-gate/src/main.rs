use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();

    let subcommand = match args.get(1) {
        Some(cmd) => cmd,
        None => {
            // No args = serve (not yet implemented)
            eprintln!("usage: group-gate [healthcheck|policy-version|policy-check <file>]");
            process::exit(2);
        }
    };

    match subcommand.as_str() {
        "healthcheck" => {
            // Not yet implemented
            eprintln!("usage: group-gate [healthcheck|policy-version|policy-check <file>]");
            process::exit(2);
        }
        "policy-version" => {
            // Not yet implemented
            eprintln!("usage: group-gate [healthcheck|policy-version|policy-check <file>]");
            process::exit(2);
        }
        "policy-check" => {
            // Not yet implemented
            eprintln!("usage: group-gate [healthcheck|policy-version|policy-check <file>]");
            process::exit(2);
        }
        _ => {
            // Unknown subcommand -> exit 2 with usage on stderr
            eprintln!("usage: group-gate [healthcheck|policy-version|policy-check <file>]");
            process::exit(2);
        }
    }
}
