//! `crossover service switches|enable|disable` and `service install
//! --enable`: the machine switches for the SYSTEM input injector (ADR 0024).
//!
//! The switches are machine-wide and only an administrator can change them.
//! They live in `%ProgramData%\Crossover\desktop-input.conf`, read by the
//! service; the format and trust rules are in
//! `crossover_platform_windows::machine_switches`. Turning a switch on prints
//! what it confers, as ADR 0024 requires of the install-time text.

#[cfg(windows)]
use crossover_platform_windows::machine_switches::MachineSwitches;
use crossover_platform_windows::machine_switches::Switch;

/// Said when a secure-desktop switch is turned on, until the per-peer
/// grants that go with it exist: the worker still gives up control on the
/// secure desktop. Remove with the slice that adds those grants.
#[cfg(windows)]
const SECURE_DESKTOP_NOT_YET_ACTIVE: &str = "This build records the sign-in-screen and \
                                             elevation-prompt switches, but does not yet drive \
                                             the secure desktop; that arrives with the per-peer \
                                             grants in a later build (ADR 0024).";

// Used by the Windows commands only; kept on every OS so its tests run there.
#[cfg_attr(not(windows), allow(dead_code))]
/// The switch's command-line name, as `crossover service enable` takes it.
fn cli_name(switch: Switch) -> String {
    switch.key().replace('_', "-")
}

// Used by the Windows commands only; kept on every OS so its tests run there.
#[cfg_attr(not(windows), allow(dead_code))]
/// What turning `switch` on lets a peer do, printed when it is turned on.
fn consequence(switch: Switch) -> &'static str {
    match switch {
        Switch::UserDesktop => {
            "A trusted peer's keyboard and mouse input on this desktop is delivered by a SYSTEM \
             process, so it reaches windows Crossover cannot otherwise reach: virtual machine \
             consoles such as a focused VMware window, and any SYSTEM-integrity window. A peer \
             still needs its keyboard and mouse permissions. Standard users' sessions are \
             excluded unless user-desktop-standard-users is also on."
        }
        Switch::SignInScreen => {
            "A trusted peer can drive this machine's lock and sign-in screen, including typing a \
             password there, but only a peer that also holds its own sign-in-screen grant, which \
             no peer has by default."
        }
        Switch::ElevationPrompt => {
            "A trusted peer can drive UAC elevation prompts, approving elevation as you would, \
             but only a peer that also holds its own elevation-prompt grant, which no peer has \
             by default."
        }
        Switch::UserDesktopStandardUsers => {
            "In a standard user's session, the user-desktop switch also lets a trusted peer drive \
             elevated windows on that desktop, for example an administrator's over-the-shoulder \
             elevation, which the standard user cannot do themselves. It has no effect unless \
             user-desktop is also on."
        }
    }
}

/// `crossover service switches`.
///
/// # Errors
///
/// On Windows, if `%ProgramData%` is not set. An unreadable or untrusted
/// file is reported, not an error: the service reads it as every switch off,
/// and so does this display.
// One signature on every OS: only the Windows half can fail.
#[cfg_attr(not(windows), allow(clippy::unnecessary_wraps))]
pub fn show() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use crossover_platform_windows::machine_switches_file;
        let path = machine_switches_file::default_path()?;
        let switches = match machine_switches_file::read(&path) {
            Ok(switches) => switches,
            Err(error) => {
                println!("The switches file is not used, so every switch is off: {error}.");
                println!(
                    "Rewrite it from an elevated console with `crossover service enable` or \
                     `crossover service disable`."
                );
                MachineSwitches::default()
            }
        };
        println!(
            "Machine switches for the SYSTEM input injector (ADR 0024), from {}:",
            path.display()
        );
        print_switches(switches);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        print_unsupported();
        Ok(())
    }
}

/// `crossover service enable|disable <switch>`.
///
/// # Errors
///
/// On Windows, if the console is not elevated or the file cannot be written.
pub fn set(switch: Switch, on: bool) -> anyhow::Result<()> {
    set_many(&[switch], on)
}

/// Turn every switch in `switches` on (or off) in one write. Used by `set`
/// and by `crossover service install --enable`.
///
/// # Errors
///
/// As [`set`].
// One signature on every OS: only the Windows half can fail.
#[cfg_attr(not(windows), allow(clippy::unnecessary_wraps))]
pub fn set_many(switches: &[Switch], on: bool) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use crossover_platform_windows::machine_switches_file;
        let path = machine_switches_file::default_path()?;
        let mut current = match machine_switches_file::read(&path) {
            Ok(current) => current,
            Err(error) => {
                // The service already reads this file as every switch off;
                // rewriting it from that state changes nothing it acts on.
                println!(
                    "Replacing the switches file, which was not used ({error}); every other \
                     switch is off."
                );
                MachineSwitches::default()
            }
        };
        for &switch in switches {
            current.set(switch, on);
        }
        machine_switches_file::write(&path, &current)?;

        for &switch in switches {
            println!(
                "Turned {} {}.",
                cli_name(switch),
                if on { "on" } else { "off" }
            );
            if on {
                println!("  {}", consequence(switch));
            }
        }
        if on
            && current.get(Switch::UserDesktop)
            && !current.get(Switch::UserDesktopStandardUsers)
            && switches.contains(&Switch::UserDesktop)
        {
            println!(
                "  Sessions whose worker is not elevated (standard users) stay excluded; \
                 `crossover service enable user-desktop-standard-users` includes them."
            );
        }
        if on
            && switches
                .iter()
                .any(|switch| matches!(switch, Switch::SignInScreen | Switch::ElevationPrompt))
        {
            println!("{SECURE_DESKTOP_NOT_YET_ACTIVE}");
        }
        if on && switches.contains(&Switch::UserDesktop) {
            println!(
                "Takes effect the next time the service starts your worker: sign out and back \
                 in, or restart the Crossover service."
            );
        }
        println!();
        print_switches(current);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (switches, on);
        print_unsupported();
        Ok(())
    }
}

#[cfg(windows)]
fn print_switches(switches: MachineSwitches) {
    for switch in Switch::ALL {
        println!(
            "  {:<29} {}",
            cli_name(switch),
            if switches.get(switch) { "on" } else { "off" }
        );
    }
}

#[cfg(not(windows))]
fn print_unsupported() {
    println!(
        "The machine switches configure the Windows SYSTEM input injector (ADR 0024) and have \
         no meaning on this platform."
    );
}

#[cfg(test)]
mod tests {
    use super::{Switch, cli_name, consequence};

    #[test]
    fn cli_names_match_what_the_parser_accepts() {
        let names: Vec<String> = Switch::ALL.into_iter().map(cli_name).collect();
        assert_eq!(
            names,
            [
                "user-desktop",
                "sign-in-screen",
                "elevation-prompt",
                "user-desktop-standard-users"
            ]
        );
    }

    #[test]
    fn every_switch_says_what_it_confers() {
        for switch in Switch::ALL {
            assert!(!consequence(switch).is_empty(), "{switch}");
        }
    }
}
