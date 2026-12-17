//! `crossover-desktop-input`: the SYSTEM input injector (ADR 0024).
//!
//! The service launches this binary as SYSTEM in the user's session, beside
//! the worker, when an administrator has turned on at least one machine
//! switch. It delivers the input the worker has already authenticated and
//! authorized to places the worker cannot reach: windows on the user's
//! desktop that drop high-integrity input (a focused `VMware` console), the
//! lock and sign-in screen, and UAC prompts.
//!
//! ## What it is not
//!
//! It holds no network, TLS, protocol, pairing, or clipboard code: those stay
//! in the worker. Its only input is one local pipe that admits only the
//! worker the service launched, carrying fixed-size key, button, motion,
//! scroll, cursor-placement, and release records (`crossover-desktop-pipe`).
//! A compromised worker can make it type and click, on desktops whose route
//! the administrator turned on, and nothing else.
//!
//! ## Command line
//!
//! `crossover-desktop-input --worker-pid <pid> --routes <routes>`, where
//! `<routes>` is `none` or a comma-separated list of `user_desktop`,
//! `sign_in_screen`, and `elevation_prompt`, as the service decided them from
//! the machine switches and the worker's integrity. The injector enforces
//! the routes itself.

// The identity source shared with `crossover.exe`, included rather than
// linked so it costs this binary no dependency edge.
#[path = "../../build_info.rs"]
mod build_info;

// Pure, and compiled on every OS so its tests run there; only the Windows
// half calls it.
#[cfg_attr(not(windows), allow(dead_code))]
mod engine;
#[cfg(windows)]
mod logging;
#[cfg(windows)]
mod run;

use crossover_platform_windows::machine_switches::Routes;

/// The injector's launch arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct Args {
    worker_pid: u32,
    routes: Routes,
}

/// Parse the launch arguments (without the program name). Strict: each flag
/// exactly once, nothing else, so a launch the service did not mean is
/// refused rather than guessed at.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut worker_pid = None;
    let mut routes = None;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--worker-pid" if worker_pid.is_none() => {
                let pid: u32 = value
                    .parse()
                    .map_err(|_| format!("--worker-pid `{value}` is not a process id"))?;
                if pid == 0 {
                    return Err("--worker-pid 0 is not a process".to_owned());
                }
                worker_pid = Some(pid);
            }
            "--routes" if routes.is_none() => routes = Some(Routes::from_arg(value)?),
            other => return Err(format!("unexpected or repeated argument `{other}`")),
        }
    }
    Ok(Args {
        worker_pid: worker_pid.ok_or("--worker-pid is required")?,
        routes: routes.ok_or("--routes is required")?,
    })
}

fn main() {
    // Handled first, as in crossover-svc: someone asking what the copy in
    // Program Files is.
    if build_info::reported_version() {
        return;
    }
    #[cfg(windows)]
    std::process::exit(run::main());
    #[cfg(not(windows))]
    {
        eprintln!("crossover-desktop-input runs only on Windows (ADR 0024).");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::{Args, parse_args};
    use crossover_platform_windows::machine_switches::Routes;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_service_launch_line_parses() {
        let parsed = parse_args(&args(&[
            "--worker-pid",
            "4948",
            "--routes",
            "user_desktop,elevation_prompt",
        ]))
        .expect("parses");
        assert_eq!(
            parsed,
            Args {
                worker_pid: 4948,
                routes: Routes {
                    user_desktop: true,
                    sign_in_screen: false,
                    elevation_prompt: true
                },
            }
        );
        let reordered = parse_args(&args(&["--routes", "none", "--worker-pid", "7"])).unwrap();
        assert_eq!(reordered.routes, Routes::default());
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            &[][..],
            &["--worker-pid", "1"],
            &["--routes", "none"],
            &["--worker-pid", "0", "--routes", "none"],
            &["--worker-pid", "-1", "--routes", "none"],
            &["--worker-pid", "x", "--routes", "none"],
            &["--worker-pid", "1", "--routes", "everything"],
            &["--worker-pid", "1", "--routes", "none", "--worker-pid", "2"],
            &["--worker-pid", "1", "--routes", "none", "--extra", "x"],
            &["--worker-pid", "1", "--routes"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    /// ADR 0024 holds this binary to crossover-svc's rule: no network,
    /// TLS, protocol, pairing, or clipboard code in the SYSTEM process.
    /// Checked on the resolved graph, for Windows, so a transitive edge
    /// added anywhere below is caught too.
    #[test]
    fn the_dependency_graph_has_no_network_or_protocol_code() {
        let Some(cargo) = std::env::var_os("CARGO") else {
            return;
        };
        let output = std::process::Command::new(cargo)
            .args([
                "tree",
                "-p",
                "crossover-desktop-input",
                "-e",
                "normal",
                "--prefix",
                "none",
                "--target",
                "x86_64-pc-windows-msvc",
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("run cargo tree");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = String::from_utf8_lossy(&output.stdout);
        let crates: Vec<&str> = tree
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert!(
            crates.contains(&"crossover-desktop-pipe"),
            "the tree was read: {tree}"
        );
        for forbidden in [
            "crossover-core",
            "crossover-protocol",
            "crossover-security",
            "crossover-topology",
            "tokio",
            "rustls",
            "ring",
            "aws-lc-rs",
            "quinn",
            "socket2",
            "mio",
        ] {
            assert!(
                !crates.contains(&forbidden),
                "{forbidden} is in the injector's graph"
            );
        }
    }
}
