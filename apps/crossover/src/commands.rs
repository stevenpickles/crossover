//! Command implementations: pairing, trusted-peer management, status.
//!
//! Each command follows the same shape: open secure storage, load what it
//! needs, act, persist, and print a concise human summary — detailed
//! diagnostics go to structured logs (docs/ARCHITECTURE.md §9, §10).

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crossover_core::outbound::{BudgetedReceiver, CommandReceiver, command_lanes};
use crossover_core::pairing::{PairingListener, pair_with};
use crossover_core::supervision::{
    DisconnectReason, KeepaliveConfig, SessionEvent, SupervisorConfig, run_session,
    supervise_outbound,
};
use crossover_core::{
    ClipboardConfig, ClipboardGrant, ControlConfig, ControlNotice, CrossingKind, CrossingMap,
    EdgeCrossing, EdgeDetectDriver, EstablishedSession, FileReceive, FileSend, FrameTarget,
    InputControlEvent, InputGrant, LiveLayout, LocalNode, Metrics, OutboundSender, ResumeNotifier,
    SeamlessInputs, SessionCommand, SessionListener, SessionOptions, SyncEvent, clipboard_sync,
    edge_detect, implicit_crossing_source, input_control, live_crossing_source, outbound_channel,
};
use crossover_platform::DisplayInfo;
use crossover_platform::SecureStorage;
use crossover_platform::{ServiceError, ServiceStatus};
use crossover_protocol::DEFAULT_PORT;
use crossover_protocol::hello::{FeatureFlags, MessageType};
use crossover_protocol::input::{InputBatch, WireInputEvent};
use crossover_security::pairing::{PairedPeer, PairingCode, PairingIdentity};
use crossover_security::{
    CertifiedIdentity, DeviceIdentity, PeerPermissions, SpkiFingerprint, TrustStore, TrustedPeer,
};
use crossover_topology::{DeviceId, Layout};

use crate::config::LayoutSource;
use crate::console::{self, ConsoleCommand};
use crate::storage::{
    open_clipboard_provider, open_cursor_mask, open_display, open_file_blob_builder,
    open_image_converter, open_input, open_secure_storage, open_service_manager, open_spool,
    open_virtual_files,
};
use crate::topology_state::{TopologyStateWriter, initial_state, watch_own_display};
use crate::topology_sync::{TopologyEvent, TopologyHandle, TopologyInputs, TopologySync};

/// One ceremony's allowance, listener and connector alike. Generous
/// enough to read a code off one screen and type it on another; bounded
/// because everything is (NFR-1).
const PAIRING_TIMEOUT: Duration = Duration::from_mins(2);

/// How often the edge detector samples the cursor while watching an edge
/// (ADR 0009). ~125 Hz: snappy enough that a crossing feels instant, and
/// the cursor pins at the edge so nothing is missed between polls.
const EDGE_POLL_INTERVAL: Duration = Duration::from_millis(8);

/// How often the running process reloads the trust store to enforce
/// revocation on *active* sessions (ADR 0010). A deliberate LAN revocation
/// tolerates a bounded few-second latency; this reuses the listener's
/// per-accept load path.
const REVOCATION_POLL: Duration = Duration::from_secs(2);

/// How often `apply_config_changes` checks `config.toml`'s modification
/// time for a re-read (ADR 0018), and — on the same tick, whether or not
/// the file changed — refreshes the topology state file's heartbeat.
/// Derived from [`crossover_topology::HEARTBEAT_INTERVAL_MS`] rather than a
/// literal 2 s, so the two cannot drift apart: the heartbeat's staleness
/// math ([`crossover_topology::HEARTBEAT_STALE_AFTER_MS`]) assumes the
/// worker refreshes it at exactly this cadence.
const CONFIG_POLL: Duration = Duration::from_millis(crossover_topology::HEARTBEAT_INTERVAL_MS);

/// How long the run keeps going after asking the control driver to end
/// control because the Windows session is ending, so the `ReleaseAllInput`
/// it sends reaches the peer before teardown starts. A fraction of the
/// capture window's hold on `WM_ENDSESSION`
/// (`crossover_platform_windows::session_end::SESSION_END_GRACE`), which
/// also has to cover the teardown and the exit.
const SESSION_END_RELEASE_FLUSH: Duration = Duration::from_millis(250);

/// `crossover pair --listen [--bind <addr>]`
pub async fn pair_listen(device_name: &str, bind: Option<String>) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let (identity, generated) = DeviceIdentity::load_or_generate(&*storage, device_name)
        .context("loading device identity")?;
    if generated {
        println!(
            "Generated a new device identity for \"{}\".",
            identity.device_name()
        );
    }

    let bind = bind.unwrap_or_else(|| format!("0.0.0.0:{DEFAULT_PORT}"));
    let listener = PairingListener::bind(bind.as_str())
        .await
        .with_context(|| format!("binding pairing listener on {bind}"))?;
    let code = PairingCode::generate().context("generating pairing code")?;

    println!();
    println!(
        "Listening for a pairing attempt on {}.",
        listener.local_addr()?
    );
    println!();
    println!("    Pairing code:  {code}");
    println!();
    println!(
        "On the other machine, run:  crossover pair <this-machine-address:port>\n\
         and type the code when prompted. This code is valid for one\n\
         attempt, for {} seconds.",
        PAIRING_TIMEOUT.as_secs()
    );

    let peer = listener
        .accept_and_pair(local_pairing_identity(&identity)?, &code, PAIRING_TIMEOUT)
        .await
        .context("pairing failed")?;

    persist_paired_peer(&*storage, &peer, None)?;
    print_paired(&peer);
    Ok(())
}

/// `crossover pair <address>`
pub async fn pair_connect(device_name: &str, address: &str) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let (identity, generated) = DeviceIdentity::load_or_generate(&*storage, device_name)
        .context("loading device identity")?;
    if generated {
        println!(
            "Generated a new device identity for \"{}\".",
            identity.device_name()
        );
    }

    // Typing the code IS the verification ceremony (ADR 0002); it is
    // read interactively, never passed on the command line where shell
    // history would retain it.
    print!("Enter the pairing code shown on the other machine: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading pairing code")?;
    let code = PairingCode::parse(&line).context("invalid pairing code")?;

    let peer = pair_with(
        address,
        local_pairing_identity(&identity)?,
        &code,
        PAIRING_TIMEOUT,
    )
    .await
    .context("pairing failed")?;

    persist_paired_peer(&*storage, &peer, Some(address))?;
    print_paired(&peer);
    Ok(())
}

/// `crossover peers`
pub fn peers_list() -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let store = TrustStore::load(&*storage).context("loading trust store")?;

    if store.peers().is_empty() {
        println!("No trusted peers. Pair one with `crossover pair`.");
        return Ok(());
    }

    println!("{} trusted peer(s):", store.peers().len());
    println!();
    for peer in store.peers() {
        println!("  {}  ({})", peer.device_name(), peer.peer_id());
        println!("      fingerprint:    {}", peer.fingerprint());
        println!("      first paired:   {}", age(peer.first_paired_unix()));
        println!(
            "      last connected: {}",
            peer.last_connected_unix()
                .map_or_else(|| "never".to_owned(), age)
        );
        // Printed for every peer, granted or not: a permission you can
        // only see when it is on is one you cannot audit (ADR 0015 —
        // this is the grant that reaches the filesystem).
        println!(
            "      send files:     {}",
            if peer.may_receive_files() {
                "ALLOWED"
            } else {
                "not allowed"
            }
        );
        // Both clipboard directions, always, for the same auditability
        // reason — and worded as what flows where, because the stored names
        // (`clipboard_send`, `clipboard_receive`) read backwards from the
        // peer's side.
        let permissions = peer.permissions();
        println!(
            "      clipboard in:   {}",
            if permissions.clipboard_receive {
                "allowed (its copies reach your clipboard)"
            } else {
                "DENIED (its copies and files are refused)"
            }
        );
        println!(
            "      clipboard out:  {}",
            if permissions.clipboard_send {
                "allowed (your copies are sent to it)"
            } else {
                "DENIED (your copies stay here)"
            }
        );
        // What the peer may do to *this* machine's input (ADR 0021), for
        // every peer, granted or not.
        let allowed = |granted: bool| if granted { "allowed" } else { "DENIED" };
        println!(
            "      input here:     keyboard {}, mouse {}",
            allowed(permissions.keyboard),
            allowed(permissions.mouse)
        );
        // The secure-desktop grants (ADR 0024), for every peer: off unless
        // the user granted them, and worded as the exception they are.
        let granted = |on: bool| if on { "ALLOWED" } else { "not allowed" };
        println!(
            "      sign-in screen: {}",
            granted(permissions.sign_in_screen)
        );
        println!(
            "      UAC prompts:    {}",
            granted(permissions.elevation_prompt)
        );
        if !peer.remembered_addresses().is_empty() {
            println!(
                "      addresses:      {}",
                peer.remembered_addresses().join(", ")
            );
        }
    }
    println!();
    println!("Revoke a peer with `crossover peers remove <device-id>`.");
    println!(
        "Let a peer send you files with `crossover peers allow-files <device-id>` \
         (`deny-files` to withdraw)."
    );
    println!(
        "Stop the clipboard with a peer with `crossover peers deny-clipboard <device-id> \
         [--incoming] [--outgoing]` (`allow-clipboard` to restore)."
    );
    println!(
        "Stop a peer driving this machine with `crossover peers deny-input <device-id> \
         [--keyboard] [--mouse]` (`allow-input` to restore)."
    );
    println!(
        "Let a peer drive the lock and sign-in screen, or UAC prompts, with `crossover peers \
         allow-sign-in-screen <device-id>` or `allow-elevation-prompt <device-id>` (`deny-…` \
         to withdraw)."
    );
    Ok(())
}

/// One of the two per-peer secure-desktop grants (ADR 0024).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureDesktopGrant {
    /// `sign_in_screen`: the lock and sign-in screen.
    SignInScreen,
    /// `elevation_prompt`: UAC elevation prompts.
    ElevationPrompt,
}

impl SecureDesktopGrant {
    /// The verb suffix and machine-switch name, as the command line spells
    /// both.
    fn cli_name(self) -> &'static str {
        match self {
            Self::SignInScreen => "sign-in-screen",
            Self::ElevationPrompt => "elevation-prompt",
        }
    }

    /// What holding the grant lets the peer do, in plain words.
    fn consequence(self) -> &'static str {
        match self {
            Self::SignInScreen => {
                "drive this machine's lock and sign-in screen, including typing a password there"
            }
            Self::ElevationPrompt => "drive UAC prompts, approving elevation as you would",
        }
    }
}

/// `crossover peers allow-sign-in-screen|deny-sign-in-screen <device-id>`
/// and `allow-elevation-prompt|deny-elevation-prompt <device-id>` (ADR
/// 0024).
///
/// The only path that changes either flag, and it takes a device id the
/// user typed on the controlled machine: pairing does not grant them, an
/// upgrade does not confer them, and nothing on the wire reaches here
/// (docs/SECURITY.md invariant 8). A running worker picks the change up on
/// its next trust poll.
pub fn peers_set_secure_desktop(
    device_id: Uuid,
    grant: SecureDesktopGrant,
    allowed: bool,
) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let mut store = TrustStore::load(&*storage).context("loading trust store")?;

    let previous = match grant {
        SecureDesktopGrant::SignInScreen => store.set_sign_in_screen(device_id, allowed),
        SecureDesktopGrant::ElevationPrompt => store.set_elevation_prompt(device_id, allowed),
    };
    let Some(previous) = previous else {
        anyhow::bail!("no trusted peer with device id {device_id}; `crossover peers` lists them");
    };
    let name = store
        .find_by_peer_id(device_id)
        .map_or_else(String::new, |peer| peer.device_name().to_owned());
    let switch = grant.cli_name();

    if previous == allowed {
        println!(
            "\"{name}\" ({device_id}) {} the {switch} grant; nothing changed.",
            if allowed {
                "already holds"
            } else {
                "already lacks"
            }
        );
        return Ok(());
    }
    store.save(&*storage).context("persisting trust store")?;
    // Who may reach the secure desktop, and since when, belongs in the log
    // as well as on the terminal (NFR-3).
    tracing::info!(
        peer = %device_id,
        grant = switch,
        allowed,
        "secure-desktop permission changed"
    );

    if allowed {
        println!(
            "\"{name}\" ({device_id}) may now {}. No other peer gains this.",
            grant.consequence()
        );
        println!(
            "This takes effect only if an administrator has also turned on the {switch} \
             machine switch (`crossover service enable {switch}`), and the peer still needs its \
             keyboard and mouse permissions."
        );
        println!("Withdraw it with `crossover peers deny-{switch} {device_id}`.");
    } else {
        println!(
            "\"{name}\" ({device_id}) may no longer {}. A running Crossover applies this \
             within a few seconds.",
            grant.consequence()
        );
    }
    Ok(())
}

/// `crossover peers allow-input <device-id>` / `peers deny-input
/// <device-id>`, each optionally narrowed with `--keyboard` / `--mouse`
/// (ADR 0021).
///
/// Local and explicit: nothing on the wire reaches these flags. A running
/// worker applies a change on its next trust poll — to a peer controlling
/// this machine at that moment, too: losing both kinds ends its control,
/// and losing one releases whatever of that kind it holds down.
pub fn peers_set_input(
    device_id: Uuid,
    keyboard: bool,
    mouse: bool,
    allowed: bool,
) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let mut store = TrustStore::load(&*storage).context("loading trust store")?;
    let unknown = || {
        anyhow::anyhow!("no trusted peer with device id {device_id}; `crossover peers` lists them")
    };

    let mut changed = false;
    if keyboard {
        let previous = store.set_keyboard(device_id, allowed).ok_or_else(unknown)?;
        changed |= previous != allowed;
    }
    if mouse {
        let previous = store.set_mouse(device_id, allowed).ok_or_else(unknown)?;
        changed |= previous != allowed;
    }
    let name = store
        .find_by_peer_id(device_id)
        .map_or_else(String::new, |peer| peer.device_name().to_owned());
    let which = match (keyboard, mouse) {
        (true, true) => "the keyboard and the pointer",
        (true, false) => "the keyboard",
        _ => "the pointer",
    };

    if !changed {
        println!(
            "\"{name}\" ({device_id}) was already {} {which} on this machine; nothing changed.",
            if allowed { "allowed" } else { "denied" }
        );
        return Ok(());
    }
    store.save(&*storage).context("persisting trust store")?;
    // Who may drive this machine, and since when, belongs in the log as
    // well as on the terminal (NFR-3).
    tracing::info!(
        peer = %device_id,
        keyboard = keyboard.then_some(allowed),
        mouse = mouse.then_some(allowed),
        "input permission changed"
    );
    if allowed {
        println!("\"{name}\" ({device_id}) may now use {which} on this machine.");
    } else {
        println!(
            "\"{name}\" ({device_id}) may no longer use {which} on this machine. A running \
             Crossover applies this within a few seconds, including to control in progress."
        );
    }
    Ok(())
}

/// `crossover peers allow-clipboard <device-id>` / `peers deny-clipboard
/// <device-id>`, each optionally narrowed with `--incoming` / `--outgoing`
/// (docs/SECURITY.md §4, T9).
///
/// Local and explicit, like the file verbs: nothing on the wire reaches
/// these flags. Pairing grants both, so this is how a user narrows a
/// pairing, and how they undo that. A running worker picks the change up
/// on its next trust poll, without a reconnect.
pub fn peers_set_clipboard(
    device_id: Uuid,
    incoming: bool,
    outgoing: bool,
    allowed: bool,
) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let mut store = TrustStore::load(&*storage).context("loading trust store")?;

    let mut changed = false;
    if incoming {
        let Some(previous) = store.set_clipboard_receive(device_id, allowed) else {
            anyhow::bail!(
                "no trusted peer with device id {device_id}; `crossover peers` lists them"
            );
        };
        changed |= previous != allowed;
    }
    if outgoing {
        let Some(previous) = store.set_clipboard_send(device_id, allowed) else {
            anyhow::bail!(
                "no trusted peer with device id {device_id}; `crossover peers` lists them"
            );
        };
        changed |= previous != allowed;
    }
    let name = store
        .find_by_peer_id(device_id)
        .map_or_else(String::new, |peer| peer.device_name().to_owned());
    let which = match (incoming, outgoing) {
        (true, true) => "in either direction",
        (true, false) => "into your clipboard (incoming)",
        _ => "out of your clipboard (outgoing)",
    };

    if !changed {
        println!(
            "Clipboard with \"{name}\" ({device_id}) {which} was already {}; nothing changed.",
            if allowed { "allowed" } else { "denied" }
        );
        return Ok(());
    }
    store.save(&*storage).context("persisting trust store")?;
    // The record of who may reach whose clipboard, and when, belongs in the
    // log as well as on the terminal (NFR-3), as the file grant's does.
    tracing::info!(
        peer = %device_id,
        clipboard_receive = incoming.then_some(allowed),
        clipboard_send = outgoing.then_some(allowed),
        "clipboard permission changed"
    );
    if allowed {
        println!("Clipboard with \"{name}\" ({device_id}) is now allowed {which}.");
    } else {
        println!(
            "Clipboard with \"{name}\" ({device_id}) is now denied {which}. A running \
             Crossover applies this within a few seconds; content already delivered \
             stays where it is."
        );
        if incoming {
            println!(
                "Incoming covers files too: they reach you through your clipboard, so \
                 this peer's files are refused whatever `allow-files` says."
            );
        }
    }
    Ok(())
}

/// `crossover peers allow-files <device-id>` / `peers deny-files <device-id>`
///
/// The only path that changes `file_receive`, and it takes a device id the
/// user typed on the receiving machine. Nothing on the wire reaches here:
/// pairing does not grant the permission and a peer cannot ask for it
/// (docs/SECURITY.md invariant 8, ADR 0015).
pub fn peers_set_file_receive(device_id: Uuid, allowed: bool) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let mut store = TrustStore::load(&*storage).context("loading trust store")?;

    let Some(previous) = store.set_file_receive(device_id, allowed) else {
        anyhow::bail!("no trusted peer with device id {device_id}; `crossover peers` lists them");
    };
    let name = store
        .find_by_peer_id(device_id)
        .map_or_else(String::new, |peer| peer.device_name().to_owned());

    if previous == allowed {
        println!(
            "\"{name}\" ({device_id}) may {}send you files; nothing changed.",
            if allowed { "already " } else { "already not " }
        );
        return Ok(());
    }
    store.save(&*storage).context("persisting trust store")?;
    // A permission change on the filesystem-write surface belongs in the
    // log as well as on the terminal: it is the record of who consented to
    // what, and when (NFR-3).
    tracing::info!(
        peer = %device_id,
        file_receive = allowed,
        "file-receive permission changed"
    );

    if allowed {
        println!(
            "\"{name}\" ({device_id}) may now send you files. Offers from other \
             peers are still refused."
        );
        println!(
            "Withdraw it with `crossover peers deny-files {device_id}`; revoking \
             trust entirely removes it too."
        );
    } else {
        println!(
            "\"{name}\" ({device_id}) may no longer send you files. Further offers \
             are refused; anything already delivered stays where it landed \
             (ADR 0015)."
        );
    }
    Ok(())
}

/// `crossover peers remove <device-id>`
pub fn peers_remove(device_id: Uuid) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;
    let mut store = TrustStore::load(&*storage).context("loading trust store")?;

    let Some(removed) = store.remove_by_peer_id(device_id) else {
        anyhow::bail!("no trusted peer with device id {device_id}; `crossover peers` lists them");
    };
    store.save(&*storage).context("persisting trust store")?;

    println!(
        "Revoked \"{}\" ({}). New connections are rejected; any active \
         session ends within a couple of seconds (ADR 0010).",
        removed.device_name(),
        removed.peer_id()
    );
    Ok(())
}

/// `crossover status`
pub fn status(device_name: &str) -> anyhow::Result<()> {
    let storage = open_secure_storage()?;

    match DeviceIdentity::load(&*storage).context("loading device identity")? {
        Some(identity) => {
            println!("Device identity");
            println!("  name:        {}", identity.device_name());
            println!("  device id:   {}", identity.device_id());
            println!("  fingerprint: {}", identity.spki_fingerprint()?);
            println!("  created:     {}", age(identity.created_at_unix()));
        }
        None => {
            println!(
                "No device identity yet (one will be generated as \"{device_name}\" \
                 on first pairing)."
            );
        }
    }

    let store = TrustStore::load(&*storage).context("loading trust store")?;
    println!();
    println!("Trusted peers: {}", store.peers().len());

    // Background service (ADR 0011): surfaced here so a user can tell at a
    // glance whether unattended operation is set up, without opening
    // services.msc. Quiet on platforms with no service implementation.
    match open_service_manager()?.status() {
        Ok(ServiceStatus::NotInstalled) => {
            println!();
            println!("Background service: not installed (`crossover service install`)");
        }
        Ok(ServiceStatus::Installed { running }) => {
            println!();
            println!(
                "Background service: installed, {}",
                if running { "running" } else { "stopped" }
            );
        }
        Err(ServiceError::Unsupported) => {}
        Err(error) => {
            println!();
            println!("Background service: status unavailable ({error})");
        }
    }
    Ok(())
}

/// A commented example config for `crossover config` to show when no file
/// exists yet — the user can save it verbatim and edit. Schema 2: `[layout]`
/// is what `crossover layout` writes (sketched here, commented out, since
/// this build cannot draw one for you); `[seamless] side` is shown because
/// it is what actually works today, deprecated but functional (ADR 0018).
const EXAMPLE_CONFIG: &str = r#"# Crossover startup configuration (sectioned, versioned). Any `crossover run`
# flag can live here; a flag on the command line always overrides the file
# (except an explicit [layout], which wins over --left/--right — ADR 0018).
schema_version = 2

[device]
name = "machine-b"

[network]
# connect = "192.168.1.151:27677"   # dial this peer
listen = "0.0.0.0:27677"            # or accept inbound peers (presence = listen)

[seamless]
# Deprecated but functional (ADR 0018): still drives a left-right seamless
# run today. Draw an arrangement instead with `crossover layout`, which
# writes [layout] below and retires this section.
side = "right"                      # "left" | "right"

# [layout] is written for you, not hand-edited: by `crossover layout`, and
# by `crossover run` itself when it adopts an arrangement drawn on the
# other machine (ADR 0018 — the peer's edit is your edit, made at the other
# desk). Either write upgrades this file to schema 2 and removes `side`,
# leaving your comments and every other section exactly as they are. This
# is the shape it writes, for reference:
# revision = 1
# origin = "8f8b1a2c-3d4e-5f60-7182-93a4b5c6d7e8"
#
# [[layout.monitor]]
# device = "8f8b1a2c-3d4e-5f60-7182-93a4b5c6d7e8"
# id = 'DELA1C3#5&1A2B3C4D&0&UID4353'
# x = 0
# y = 0
# width = 1920
# height = 1080

[cursor]
# mask = false                       # default true; false = never hide the cursor
"#;

/// `crossover config` — show where the startup config lives and its
/// current settings, or an example when there is none (Phase 6).
pub fn config_show() -> anyhow::Result<()> {
    let Some(path) = crate::paths::config_path() else {
        println!("Startup config is unavailable here (home directory could not be determined).");
        return Ok(());
    };
    println!("Startup config file:");
    println!("  {}", path.display());
    println!();
    if path.exists() {
        // Load and check it first so a typo, an unsupported schema, or a
        // [layout]/schema_version contradiction is reported, not hidden —
        // the same fatal checks `crossover run` applies at startup.
        let loaded = crate::config::load_run_config()?;
        // An invalid `[layout]` is not fatal to load — `crossover run`
        // degrades to no layout and keeps going (ADR 0011's relaunch loop
        // is the reason, see `crate::config`'s module docs) — but
        // `crossover config` exists to be the check that catches this, so
        // it is still reported loudly here even though the command itself
        // succeeds.
        if let Err(error) = &loaded.layout {
            println!(
                "WARNING: the [layout] section is invalid — `crossover run` would ignore it \
                 (seamless off, explicit control intact): {error}"
            );
            println!();
        }
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        println!("Current contents (parsed OK):");
        println!();
        for line in contents.lines() {
            println!("  {line}");
        }
    } else {
        println!("No config file yet — `crossover run` uses CLI flags until you create one.");
        println!("Save this as the file above and edit to taste:");
        println!();
        for line in EXAMPLE_CONFIG.lines() {
            println!("  {line}");
        }
    }
    Ok(())
}

/// `crossover service install` — register the background service (ADR 0011),
/// then turn on any machine switches named with `--enable` (ADR 0024).
pub fn service_install(
    enable: &[crossover_platform_windows::machine_switches::Switch],
) -> anyhow::Result<()> {
    let manager = open_service_manager()?;
    match manager.status() {
        Ok(ServiceStatus::Installed { running }) => {
            println!(
                "The Crossover background service is already installed ({}).",
                if running { "running" } else { "stopped" }
            );
            return enable_install_switches(enable);
        }
        Ok(ServiceStatus::NotInstalled) => {}
        Err(ServiceError::Unsupported) => {
            print_service_unsupported();
            return Ok(());
        }
        Err(error) => return Err(service_failure(&error, "checking the Crossover service")),
    }

    manager
        .install()
        .map_err(|error| service_failure(&error, "installing the Crossover service"))?;
    println!("Installed the Crossover background service (auto-start, runs as LocalSystem).");
    println!(
        "It starts at boot and launches `crossover run` in your session, restarting it on \
         crash (ADR 0011)."
    );
    println!(
        "Service supervision events (launches, exits, stops) are logged to \
         %ProgramData%\\Crossover\\logs — check there if the worker ever stops unexpectedly."
    );
    enable_install_switches(enable)
}

/// The `--enable` half of `crossover service install`: nothing to do when no
/// switch was named, so an install without it never touches the file.
fn enable_install_switches(
    enable: &[crossover_platform_windows::machine_switches::Switch],
) -> anyhow::Result<()> {
    if enable.is_empty() {
        return Ok(());
    }
    println!();
    crate::switches::set_many(enable, true)
}

/// `crossover service uninstall` — stop and remove the background service.
pub fn service_uninstall() -> anyhow::Result<()> {
    let manager = open_service_manager()?;
    match manager.status() {
        Ok(ServiceStatus::NotInstalled) => {
            println!("The Crossover background service is not installed; nothing to remove.");
            return Ok(());
        }
        Ok(ServiceStatus::Installed { .. }) => {}
        Err(ServiceError::Unsupported) => {
            print_service_unsupported();
            return Ok(());
        }
        Err(error) => return Err(service_failure(&error, "checking the Crossover service")),
    }

    manager
        .uninstall()
        .map_err(|error| service_failure(&error, "removing the Crossover service"))?;
    println!("Removed the Crossover background service.");
    Ok(())
}

/// `crossover service status` — report whether the service is installed.
pub fn service_status() -> anyhow::Result<()> {
    let manager = open_service_manager()?;
    match manager.status() {
        Ok(ServiceStatus::NotInstalled) => {
            println!(
                "The Crossover background service is not installed. Install it with \
                 `crossover service install` from an elevated console."
            );
        }
        Ok(ServiceStatus::Installed { running: true }) => {
            println!("The Crossover background service is installed and running.");
            println!("Supervision log: %ProgramData%\\Crossover\\logs");
        }
        Ok(ServiceStatus::Installed { running: false }) => {
            println!("The Crossover background service is installed but not running.");
            println!("Supervision log: %ProgramData%\\Crossover\\logs");
        }
        Err(ServiceError::Unsupported) => {
            print_service_unsupported();
            return Ok(());
        }
        Err(error) => return Err(service_failure(&error, "checking the Crossover service")),
    }
    Ok(())
}

/// Report that auto-start has no implementation on this platform yet, without
/// treating it as a command failure — the CLI surface is intentionally
/// platform-neutral (ADR 0011).
fn print_service_unsupported() {
    println!(
        "The background service is not available on this platform yet. On Linux and macOS, \
         auto-start will use the OS-native user-session mechanism (systemd --user / launchd) \
         when those ports land (docs/ROADMAP.md)."
    );
}

/// Render a `ServiceManager` failure as an actionable CLI error, calling out
/// elevation for the common permission case (FR-7.3).
fn service_failure(error: &ServiceError, context: &str) -> anyhow::Error {
    match error {
        ServiceError::PermissionDenied { reason } => anyhow::anyhow!(
            "{context}: {reason}. Re-run this command from an elevated console \
             (right-click → Run as administrator)."
        ),
        other => anyhow::anyhow!("{context}: {other}"),
    }
}

/// `crossover layout` — open the display layout editor (ADR 0019).
///
/// The editor is its own binary and its own process: it is started, not
/// hosted. This command exists because the editor ships beside `crossover.exe`
/// rather than on `PATH`, and because a user who knows one Crossover command
/// should not have to learn where its files live.
pub fn layout() -> anyhow::Result<()> {
    let editor = crate::storage::sibling_binary("crossover-layout")?;
    if !editor.is_file() {
        anyhow::bail!(
            "the layout editor was not found at {}; reinstall Crossover so \
             crossover-layout{} sits next to crossover{}",
            editor.display(),
            std::env::consts::EXE_SUFFIX,
            std::env::consts::EXE_SUFFIX,
        );
    }

    // Started and let go: the editor outlives this command, and the console
    // that ran it is free immediately. Its streams go to null rather than to
    // ours so nothing it writes interleaves with a console session that has
    // moved on (`crossover run`'s notices, for instance).
    std::process::Command::new(&editor)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("starting the layout editor at {}", editor.display()))?;

    println!("Opened the Crossover layout editor.");
    Ok(())
}

/// `crossover run [--listen [--bind <addr>]] [--connect <addr>]`
///
/// Foreground session maintenance: accept trusted peers, keep an
/// outbound session alive with reconnect, and run the clipboard and
/// input-control engines over whichever session is live. Console
/// commands (`c` take control, `r` release) drive explicit control
/// transfer (Phase 3, FR-5.1); an implicit layout (deprecated
/// `--left`/`--right`, Phase 5, ADR 0009) or an explicit one drawn with
/// `crossover layout` (ADR 0018) transfers control automatically on a
/// crossing span. Ctrl-C or `q` stops.
/// Bring up input control — capture/inject behind the platform traits, the
/// control-transfer engine, cursor masking (ADR 0009), and, in seamless
/// mode, the edge detector — spawning the driver, edge wiring, and notice
/// printer. Returns the event sender and command receiver the session mux
/// needs. Capture installs no hook until the first grant.
///
/// `identity` is here for the arrangement, not for the network: a crossing
/// map is derived for a named local device (ADR 0018), and this run's
/// device id is what names it.
fn setup_input_control(
    layout_source: Option<&LayoutSource>,
    identity: &DeviceIdentity,
    metrics: &Arc<Metrics>,
    no_cursor_mask: bool,
) -> anyhow::Result<InputControl> {
    if !crate::storage::INPUT_AVAILABLE {
        return Ok(input_unavailable());
    }
    let local = DeviceId::from_bytes(*identity.device_id().as_bytes());
    let (capture, injector) = open_input()?;
    // Diagnostic switch: run without masking to isolate cursor behavior
    // from control transfer (ADR 0009).
    let cursor_mask: Arc<dyn crossover_platform::CursorMask> = if no_cursor_mask {
        tracing::info!("cursor masking disabled (--no-cursor-mask)");
        Arc::new(crossover_platform::NoopCursorMask)
    } else {
        open_cursor_mask()
    };
    let display = open_display()?;

    // The arrangement — implicit or drawn — as the crossing source both the
    // detector and cursor placement derive through, plus the mode channel
    // that keeps the detector in step with control state. Built before
    // `input_control` so its mode sender can ride in, and before the log so
    // the startup line reports the crossings this machine really has rather
    // than the configuration it was asked for (ADR 0018).
    let seamless = build_seamless(layout_source, local, &display);

    // Log the display and the derived arrangement at startup (ADR 0009,
    // ADR 0018), so a soak report shows what each side actually ran with.
    log_display_and_edge(&*display, layout_source, seamless.as_ref().map(|s| &*s.map));

    let (inputs, edge_wiring, layout_publisher) = match seamless {
        Some(seamless) => (
            Some(seamless.inputs),
            Some(seamless.wiring),
            seamless.publisher,
        ),
        None => (None, None, None),
    };
    let (control_driver, control_events, control_commands, control_notices) = input_control(
        capture,
        injector,
        cursor_mask,
        inputs,
        ControlConfig::default(),
    );
    tokio::spawn(control_driver.run());

    // With the control driver up, run the edge detector and forward its
    // crossings in as leave/return events.
    if let Some((edge_driver, crossings)) = edge_wiring {
        spawn_edge_wiring(edge_driver, crossings, control_events.clone());
    }
    tokio::spawn(print_control_notices(control_notices, Arc::clone(metrics)));

    Ok(InputControl {
        events: control_events,
        commands: control_commands,
        layout_publisher,
    })
}

/// The input control of a clipboard-only run, on a platform whose input
/// port has not landed ([`crate::storage::INPUT_AVAILABLE`]).
///
/// No control driver. The session fan-out and the console still need
/// somewhere to send control events, so a task drains them — and says so
/// where a user would otherwise be left guessing: a peer's control request
/// is logged (it goes unanswered and times out on the peer), and a console
/// request is answered on the terminal. The command lane is empty; closing
/// it only ends its own forwarder in [`merge_command_lanes`].
fn input_unavailable() -> InputControl {
    let (events, mut drained) = mpsc::channel::<InputControlEvent>(64);
    tokio::spawn(async move {
        while let Some(event) = drained.recv().await {
            match event {
                InputControlEvent::Frame { session, frame }
                    if frame.message_type
                        == crossover_protocol::hello::MessageType::ControlRequest.wire() =>
                {
                    tracing::warn!(
                        %session,
                        "control request from the peer not answered: input is not \
                         implemented on this platform yet, so this run is clipboard-only"
                    );
                }
                InputControlEvent::RequestControl | InputControlEvent::ReleaseControl => {
                    println!(
                        "Input is not implemented on this platform yet; this run shares \
                         the clipboard only."
                    );
                }
                _ => {}
            }
        }
    });
    tracing::warn!(
        "clipboard-only run: input capture, injection and display enumeration are not \
         implemented on this platform yet (docs/ROADMAP.md Phase 9.1)"
    );
    let (_no_commands, commands) = crossover_core::outbound::command_lanes();
    InputControl {
        events,
        commands,
        layout_publisher: None,
    }
}

/// What [`setup_input_control`] hands back to the composition root: the
/// control driver's two ends, plus the seam an adopted arrangement is
/// published through (ADR 0018).
struct InputControl {
    events: mpsc::Sender<InputControlEvent>,
    commands: CommandReceiver,
    layout_publisher: Option<watch::Sender<LiveLayout>>,
}

/// Start clipboard synchronization: the provider, the spool a received
/// file lands in, and the mechanism it is pasted from (ADR 0015).
///
/// Returns the event sender, the command receiver, and whether this run
/// can deliver a file at all — which needs **both** halves. A spool with
/// no paste mechanism, or a paste mechanism with no spool, is not a
/// capability, and reporting it as one would mean accepting transfers
/// nobody could use.
fn setup_clipboard_sync(
    device: Uuid,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<(mpsc::Sender<SyncEvent>, CommandReceiver, bool, FeatureFlags)> {
    let provider = open_clipboard_provider()?;
    // What this machine advertises: every symmetric capability, plus the
    // image formats this clipboard backend can actually install (ADR
    // 0016). A promise to the peer, so it is read from the backend rather
    // than assumed from the platform.
    let advertised = FeatureFlags::ADVERTISED.with_image_formats(
        provider
            .installable_image_formats()
            .iter()
            .map(|format| wire_image_format(*format)),
    );
    // The spool is opened (and swept) once per run. `None` means this run
    // cannot receive files — never a fallback to an unprotected directory,
    // which would void the guarantee the spool exists to make.
    let spool = open_spool();
    let virtual_files = open_virtual_files(spool.as_ref());
    let file_paste_ready = spool.is_some() && virtual_files.is_some();
    // The sending half's builder is wired now that the engine has a
    // transaction to drive it from (ADR 0015). It stays inert until
    // `FILE_CLIPBOARD` is advertised and a send policy is supplied: the
    // engine's default is `FileSend::Unsupported`, so nothing is packed
    // and nothing is offered until that lands.
    let blob_builder = open_file_blob_builder();
    let (driver, events, commands) = clipboard_sync(
        provider,
        spool,
        virtual_files,
        blob_builder,
        device,
        ClipboardConfig::new(),
        Some(Arc::clone(metrics)),
    )
    .context("starting clipboard sync")?;
    let driver = match open_image_converter() {
        Some(converter) => driver.with_image_converter(converter),
        None => driver,
    };
    tokio::spawn(driver.run());
    Ok((events, commands, file_paste_ready, advertised))
}

/// The wire name of a platform image format.
fn wire_image_format(
    format: crossover_platform::ClipboardImageFormat,
) -> crossover_protocol::clipboard::ImageFormat {
    use crossover_platform::ClipboardImageFormat as Platform;
    use crossover_protocol::clipboard::ImageFormat as Wire;
    match format {
        Platform::Dib => Wire::Dib,
        Platform::Png => Wire::Png,
        Platform::Jpeg => Wire::Jpeg,
    }
}

/// The image formats every live peer can install (ADR 0016): the install
/// bits each session's negotiated features carry from its peer's own
/// `Hello`, shared by all of them — the clipboard engine sends one item to
/// everyone, so it may use only a format they all take. A session without
/// chunked transfer takes no image at all.
fn peer_image_formats(live: &[(SpkiFingerprint, FeatureFlags)]) -> FeatureFlags {
    if live.is_empty() {
        return FeatureFlags::NONE;
    }
    live.iter()
        .fold(FeatureFlags::IMAGE_FORMATS, |shared, (_, features)| {
            let installs = if features.contains(FeatureFlags::CHUNKED_CLIPBOARD) {
                features.0 & FeatureFlags::IMAGE_FORMATS.0
            } else {
                0
            };
            FeatureFlags(shared.0 & installs)
        })
}

/// What `apply_config_changes` needs to know about `config.toml` as of the
/// moment this run started watching it (ADR 0018): its path, and the
/// `(mtime, len)` signature captured at the initial load — bundled into
/// one value (rather than two parameters) so its one call site in `run`
/// stays a short line, which is what keeps that already-long function
/// under clippy's line cap.
///
/// The signature is captured *before* `run` does anything else — identity,
/// trust store, clipboard and input-control setup, an outbound connection
/// attempt — not lazily inside `apply_config_changes` once its task first
/// polls, which could be well after that. Seeding the baseline from this
/// early reading is what lets an edit landing in that window reach the
/// topology state file on the task's very first re-read tick instead of
/// requiring a second edit to be noticed.
struct ConfigWatch {
    path: Option<PathBuf>,
    initial_signature: Option<(SystemTime, u64)>,
}

/// Bring up the worker's half of the worker→editor state file (ADR 0018):
/// create `~/.crossover/state` on demand, write the startup snapshot, spawn
/// the coalesced writer and the ~1 s own-display poll, and hand back what
/// `apply_config_changes` re-reads from and the writer `run`'s shutdown
/// gives a final write.
///
/// `state_writer` is `None` when no home directory was resolvable (logged
/// here as the one place that decides it) — every other topology-state
/// task tolerates that by simply having nothing to do.
fn setup_topology_state(
    identity: &DeviceIdentity,
    layout_source: Option<&LayoutSource>,
    config_path: Option<PathBuf>,
    initial_config_signature: Option<(SystemTime, u64)>,
) -> anyhow::Result<TopologyPlumbing> {
    // A second, independent `DisplayInfo` handle from the one
    // `setup_input_control` opened: both are thin, stateless Win32 query
    // wrappers, and this one is polled on its own ~1 s cadence,
    // deliberately separate from the 8 ms edge-detection poll.
    let topology_display = open_display()?;
    let topology_state_path = crate::paths::topology_state_path();
    if let Some(dir) = crate::paths::state_dir() {
        // Created on demand, the same shape `logging.rs` creates `log_dir`
        // in the first time it opens a log file.
        if let Err(error) = std::fs::create_dir_all(&dir) {
            tracing::warn!(
                error = %error,
                path = %dir.display(),
                "could not create the topology state directory"
            );
        }
    } else {
        tracing::warn!(
            "no home directory resolvable; the topology state file (ADR 0018, the layout \
             editor's input) will not be written this run"
        );
    }
    let state_writer = topology_state_path.map(|path| {
        let initial = initial_state(
            DeviceId::from_bytes(*identity.device_id().as_bytes()),
            identity.device_name().to_owned(),
            &*topology_display,
            layout_source,
        );
        Arc::new(TopologyStateWriter::start(path, initial))
    });
    // The own-display poll is spawned by `run`, not here: it now also
    // pings the layout-sync hub on a change (ADR 0018's "re-send
    // `MonitorTopology` whenever the local display configuration
    // changes"), and the hub cannot exist until this function has produced
    // the writer it reports through.
    let config_watch = ConfigWatch {
        path: config_path,
        initial_signature: initial_config_signature,
    };
    Ok(TopologyPlumbing {
        config_watch,
        state_writer,
        display: topology_display,
    })
}

/// Bring up layout sync (ADR 0018): the hub that states this machine's
/// monitors and arrangement, receives the peer's, and resolves the two.
/// Spawns the hub and — once the hub's queue exists to ping — the ~1 s
/// own-display poll that keeps both the state file and the peer current.
///
/// Returns the sender every producer talks to it on, its command lane for
/// the mux, and the handle shutdown flushes it through.
///
/// `publisher` is the seam that makes an adopted arrangement live: it is
/// `Some` only for a run whose crossings come from a *drawn* layout, since
/// there is nothing for a publication to replace otherwise (ADR 0018's
/// 2026-08-21 amendment).
///
/// `state_writer` is `None` only when no home directory resolved, which
/// `setup_topology_state` has already warned about. Two things follow, both
/// harmless and neither silent: nothing reports to the editor, and the
/// own-display poll — the thing that would re-state `MonitorTopology` on a
/// display change — is not spawned, so on that run the peer learns of a
/// display change at the next session instead. A machine with no home
/// directory has no config file either, so there was nothing to persist to
/// on it in the first place.
fn setup_layout_sync(
    identity: &DeviceIdentity,
    display: &Arc<dyn DisplayInfo>,
    layout_source: Option<&LayoutSource>,
    publisher: Option<watch::Sender<LiveLayout>>,
    metrics: &Arc<Metrics>,
    state_writer: Option<&Arc<TopologyStateWriter>>,
    config_path: Option<PathBuf>,
) -> (mpsc::Sender<TopologyEvent>, CommandReceiver, TopologyHandle) {
    let (commands_tx, commands) = command_lanes();
    let (hub, events, shutdown) = TopologySync::start(TopologyInputs {
        local: DeviceId::from_bytes(*identity.device_id().as_bytes()),
        display: Arc::clone(display),
        commands: commands_tx,
        metrics: Arc::clone(metrics),
        state: state_writer.map(Arc::clone),
        // An implicit arrangement is never synced (ADR 0018), so such a run
        // starts holding nothing and a peer's drawn layout wins outright —
        // which is exactly the schema-1 upgrade path.
        layout: match layout_source {
            Some(LayoutSource::Explicit(layout)) => Some(layout.clone()),
            Some(LayoutSource::Implicit(_)) | None => None,
        },
        publisher,
        config_path,
    });
    let task = tokio::spawn(hub.run());
    if let Some(writer) = state_writer {
        tokio::spawn(watch_own_display(
            Arc::clone(display),
            Arc::clone(writer),
            events.clone(),
        ));
    }
    (events, commands, TopologyHandle::new(shutdown, task))
}

/// Everything the display-topology half of a run needs, brought up
/// together (ADR 0018).
pub struct Topology {
    config_watch: ConfigWatch,
    state_writer: Option<Arc<TopologyStateWriter>>,
    events: mpsc::Sender<TopologyEvent>,
    commands: CommandReceiver,
    handle: TopologyHandle,
}

/// Bring up the state file, the config poll's baseline, and the layout-sync
/// hub as one unit.
///
/// They are one unit because they share three things and would otherwise
/// have to be handed them separately, in the right order, by the caller:
/// the **config path** (resolved exactly once here, so the poll that
/// watches the file and the hub that writes it cannot end up looking at
/// different ones), the **display handle** the state file and
/// `MonitorTopology` both read this desk through, and the **state writer**
/// the hub reports into — which cannot exist before this function and which
/// the hub cannot be built without.
fn setup_topology(
    identity: &DeviceIdentity,
    layout_source: Option<&LayoutSource>,
    layout_publisher: Option<watch::Sender<LiveLayout>>,
    metrics: &Arc<Metrics>,
    initial_config_signature: Option<(SystemTime, u64)>,
) -> anyhow::Result<Topology> {
    let config_path = crate::paths::config_path();
    let TopologyPlumbing {
        config_watch,
        state_writer,
        display,
    } = setup_topology_state(
        identity,
        layout_source,
        config_path.clone(),
        initial_config_signature,
    )?;
    let (events, commands, handle) = setup_layout_sync(
        identity,
        &display,
        layout_source,
        layout_publisher,
        metrics,
        state_writer.as_ref(),
        config_path,
    );
    Ok(Topology {
        config_watch,
        state_writer,
        events,
        commands,
        handle,
    })
}

/// What [`setup_topology_state`] hands [`setup_topology`].
struct TopologyPlumbing {
    config_watch: ConfigWatch,
    state_writer: Option<Arc<TopologyStateWriter>>,
    /// The display handle both the own-display poll and the layout-sync
    /// hub read this machine's monitors through — one handle, so the desk
    /// the editor is shown and the desk the peer is told about are read the
    /// same way.
    display: Arc<dyn DisplayInfo>,
}

/// Open the inbound role's listener, if this run has one, announcing the
/// address it actually bound to — which is not always the one asked for
/// (`0.0.0.0:0`, say). A failure to bind is fatal: a run told to listen
/// that silently does not is a run whose peer can never reach it.
async fn bind_listener(bind: Option<&str>) -> anyhow::Result<Option<SessionListener>> {
    let Some(bind) = bind else {
        return Ok(None);
    };
    let listener = SessionListener::bind(bind)
        .await
        .with_context(|| format!("binding listener on {bind}"))?;
    println!("Listening for trusted peers on {}.", listener.local_addr()?);
    Ok(Some(listener))
}

/// Who this run is and who it will talk to: the secure storage everything
/// reads through, this machine's identity and its TLS-presentable
/// credential, and the trust store as of startup.
struct RunIdentity {
    storage: Arc<dyn SecureStorage>,
    identity: DeviceIdentity,
    certified: CertifiedIdentity,
    store: TrustStore,
}

/// Load (or generate) this machine's identity, certify it, and read the
/// trust store — announcing all three, since "which identity, how many
/// peers, what fingerprint" is the first thing anyone diagnosing a run
/// needs and the last thing they should have to go looking for.
///
/// Refuses a run with no trusted peers: there is nothing for it to do, and
/// failing here with the pairing command named is far better than a
/// listener that accepts nobody.
fn open_run_identity(device_name: &str) -> anyhow::Result<RunIdentity> {
    let storage: Arc<dyn SecureStorage> = Arc::from(open_secure_storage()?);
    let (identity, generated) = DeviceIdentity::load_or_generate(&*storage, device_name)
        .context("loading device identity")?;
    if generated {
        println!(
            "Generated a new device identity for \"{}\".",
            identity.device_name()
        );
    }
    let certified = CertifiedIdentity::from_identity(&identity).context("certifying identity")?;

    let store = TrustStore::load(&*storage).context("loading trust store")?;
    anyhow::ensure!(
        !store.peers().is_empty(),
        "no trusted peers - pair one first with `crossover pair`"
    );

    println!(
        "Running as \"{}\" ({} trusted peer(s)); fingerprint {}",
        identity.device_name(),
        store.peers().len(),
        identity.spki_fingerprint()?
    );
    Ok(RunIdentity {
        storage,
        identity,
        certified,
        store,
    })
}

/// The console banner `run` prints once its roles are up: the command
/// help and how to stop. Its own function so `run` stays a readable
/// list of the run's parts.
fn print_run_banner() {
    println!();
    println!("{}", console::HELP);
    println!("Press Ctrl-C to stop.");
}

pub async fn run(
    device_name: &str,
    listen_bind: Option<String>,
    connect: Option<String>,
    layout_source: Option<LayoutSource>,
    no_cursor_mask: bool,
    initial_config_signature: Option<(SystemTime, u64)>,
) -> anyhow::Result<()> {
    let RunIdentity {
        storage,
        identity,
        certified,
        store,
    } = open_run_identity(device_name)?;

    // One metrics registry for the whole run, shared by every layer that
    // knows something worth counting and dumped on the way out (FR-7.3,
    // FR-7.5). Local only: nothing here leaves the machine.
    let metrics = Arc::new(Metrics::new());

    // Clipboard sync: one driver for the peer relationship; sessions of
    // either role feed it and carry its frames.
    let (sync_events, sync_commands, file_paste_ready, advertised) =
        setup_clipboard_sync(identity.device_id(), &metrics)?;

    // Input control: capture/inject, the transfer engine, cursor masking,
    // and (in seamless mode) the edge detector.
    let InputControl {
        events: control_events,
        commands: control_commands,
        layout_publisher,
    } = setup_input_control(layout_source.as_ref(), &identity, &metrics, no_cursor_mask)?;

    // Display topology (ADR 0018): what the editor needs to draw, the
    // config poll that picks its edits up, and the engine that agrees one
    // arrangement with the peer.
    let Topology {
        config_watch,
        state_writer,
        events: topology_events,
        commands: topology_commands,
        handle: topology_handle,
    } = setup_topology(
        &identity,
        layout_source.as_ref(),
        layout_publisher,
        &metrics,
        initial_config_signature,
    )?;

    // Every live session, keyed by id, so the mux can route control and
    // input frames to the exact session the engine named and broadcast
    // clipboard frames to all.
    let registry: SessionRegistry =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

    // Session lifecycle and frames fan out to every driver; every driver's
    // commands merge back into the two priority lanes (ADR 0013).
    let fanout = SessionFanout {
        sync: sync_events,
        control: control_events.clone(),
        topology: topology_events.clone(),
        metrics: Some(Arc::clone(&metrics)),
        storage: Arc::clone(&storage),
        registry: Arc::clone(&registry),
        spool_open: file_paste_ready,
    };
    let commands = merge_command_lanes([sync_commands, control_commands, topology_commands]);

    // One set of establishment options for both roles.
    let session_options = session_options(&metrics, advertised);

    // System resume, for both roles (docs/ARCHITECTURE.md §5.3); the
    // subscription lives as long as the run.
    // Every suspend also releases input; the sessions end themselves on
    // the same signal.
    // A display turning off ends only a peer's control (feature/195).
    let (resume, _power_subscriptions) = watch_power(&control_events);

    // Outbound role: supervised session with automatic reconnect.
    let (handle, events) = start_outbound(
        connect.as_ref(),
        &identity,
        &certified,
        &store,
        &session_options,
        &resume,
    );

    spawn_command_mux(Arc::clone(&registry), commands, Some(Arc::clone(&metrics)));

    // Inbound role: accept loop, one session at a time (two-machine scope).
    let listener = bind_listener(listen_bind.as_deref()).await?;
    let session_ending = session_end_signal();

    print_run_banner();
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result.context("waiting for Ctrl-C")?;
            println!("Shutting down.");
        }
        () = log_metrics_periodically(&metrics) => {}
        () = release_on_session_end(&session_ending, &control_events) => {}
        () = console_loop(&control_events) => {
            // The user typed a quit command (or stdin closed with one).
            println!("Shutting down.");
        }
        () = listener_loop(
            listener.as_ref(),
            &identity,
            &certified,
            &storage,
            &fanout,
            &registry,
            &metrics,
            &session_options,
            &resume,
        ) => {}
        () = outbound_event_loop(
            events,
            handle.clone(),
            &storage,
            &fanout,
            &registry,
            &metrics,
        ) => {}
        // Act on trust-store edits made while this run is up: revocation
        // (ADR 0010) and the file-receive grant (ADR 0015).
        () = apply_trust_changes(&fanout) => {}
        // Re-read config.toml for a changed [layout] and drive the state
        // file's heartbeat (ADR 0018). A changed, valid, explicit layout
        // is offered to the layout-sync hub, which decides whether it is
        // newer than what this run holds and states it to the peer.
        () = apply_config_changes(
            config_watch,
            state_writer.clone(),
            Some(topology_events),
        ) => {}
    }
    // At a Windows session end this teardown runs inside what remains of the
    // capture window's hold on WM_ENDSESSION, and its awaits are not
    // bounded individually: if it overruns, Windows ends the process and
    // the peer releases on disconnect, which is the guarantee it never
    // depended on this for.
    finish_run(
        handle.as_ref(),
        state_writer.as_ref(),
        topology_handle,
        &registry,
        &metrics,
    )
    .await;
    Ok(())
}

/// Woken when the Windows session ends (shutdown, restart, logoff): the
/// capture window hears it from Windows and this run then releases input and
/// ends (feature/187). Registered on every OS; only Windows ever fires it.
fn session_end_signal() -> Arc<tokio::sync::Notify> {
    let session_ending = Arc::new(tokio::sync::Notify::new());
    let notify = Arc::clone(&session_ending);
    crossover_platform_windows::session_end::on_session_end(move || notify.notify_one());
    session_ending
}

/// Once the Windows session is ending: end whichever control relationship
/// exists — the same path as the console's release, so a controller sends the
/// peer `ReleaseAllInput` and a controlled machine releases what it injected
/// — then give that a moment to reach the wire before the run tears down.
/// Nothing is left held on either machine; should the release not make it,
/// the peer still releases everything when the session drops.
async fn release_on_session_end(
    session_ending: &tokio::sync::Notify,
    control_events: &mpsc::Sender<InputControlEvent>,
) {
    session_ending.notified().await;
    tracing::info!("Windows session ending: releasing input and shutting down");
    println!("Windows session ending; shutting down.");
    // Never wait on a full queue here: the time is bounded by Windows.
    if control_events
        .try_send(InputControlEvent::ReleaseControl)
        .is_err()
    {
        tracing::warn!("could not queue the session-end release; the peer releases on disconnect");
    }
    tokio::time::sleep(SESSION_END_RELEASE_FLUSH).await;
}

/// Each time the system announces a suspend: end control through the
/// ordinary release path — a controller sends the peer `ReleaseAllInput`, a
/// controlled machine releases what it injected and hands the cursor back —
/// while every session spends `SUSPEND_RELEASE_FLUSH` flushing before it
/// closes, so the release normally reaches the peer before the close
/// (feature/193). Not strictly: it still has to pass the control driver and
/// the mux, and a release that misses the window is covered by the close.
///
/// One `ReleaseControl` ends **one** control axis — the outbound one if this
/// machine is controlling, otherwise a peer's grant over it — exactly as one
/// press of the console's release does. Should both be live at once, the
/// session close ends the other: the peer sees the disconnect and releases.
/// Unlike a Windows session end the run carries on: the resume reconnects.
///
/// Never waits on a full control queue — the OS is not waiting for this —
/// and never returns (it is spawned for the life of the run). A release
/// that cannot be queued is covered by the close itself: the peer releases
/// everything when the session drops.
async fn release_on_suspend(
    mut watch: crossover_core::ResumeWatch,
    control_events: mpsc::Sender<InputControlEvent>,
) {
    loop {
        // `transition`, not `suspending`: should this task only run again
        // after the machine has woken, the resume discards the suspend it
        // never got to act on, rather than releasing control at the user
        // just as they start working again.
        if watch.transition().await != crossover_core::PowerTransition::Suspending {
            continue;
        }
        if control_events
            .try_send(InputControlEvent::ReleaseControl)
            .is_err()
        {
            tracing::warn!("could not queue the suspend release; the peer releases on disconnect");
        }
    }
}

/// Each time the console display turns off, whatever turned it off: end a
/// peer's control of this machine, so it stops forwarding input here
/// (feature/195). Only that: sessions stay up, and so does this machine's
/// control of the peer.
///
/// Waits for room in a full control queue rather than dropping the release,
/// because no session close follows to cover for it; having waited, it sends
/// nothing, and logs nothing, if the display is back on, and covers with one
/// release however often it went off meanwhile. Never returns (it is spawned for the
/// life of the run), except once the control driver is gone.
async fn release_on_display_off(
    mut watch: crossover_core::DisplayWatch,
    control_events: mpsc::Sender<InputControlEvent>,
) {
    loop {
        watch.turned_off().await;
        let Ok(room) = control_events.reserve().await else {
            return;
        };
        if watch.still_off() {
            tracing::info!(
                "console display turned off; ending any control a peer has of this machine"
            );
            room.send(InputControlEvent::DisplayOff);
        }
    }
}

/// End-of-run teardown: signal the outbound supervisor to stop, land the
/// two files this run owns, account for sessions still live at shutdown,
/// and print the execution metrics summary.
///
/// Both file writes are here, side by side, because they are the same
/// obligation in two places (ADR 0018): the **config** gets whatever
/// arrangement the layout-sync hub adopted but has not yet written — a
/// clean quit inside a coalescing window must not lose it — and the
/// **state file** gets a final heartbeat, since it is never deleted and the
/// editor keeps showing last-known geometry while the worker is down.
async fn finish_run(
    handle: Option<&Arc<crossover_core::supervision::SupervisorHandle>>,
    state_writer: Option<&Arc<TopologyStateWriter>>,
    topology: TopologyHandle,
    registry: &SessionRegistry,
    metrics: &Metrics,
) {
    if let Some(handle) = handle {
        handle.shutdown();
    }
    // The hub first: it can still change what the state file should report
    // (its adoption writes the config and then reports), so flushing it
    // before the final snapshot is what keeps the two agreeing.
    topology.shutdown().await;
    if let Some(writer) = state_writer {
        writer.write_final().await;
    }
    close_live_sessions(registry, metrics);
    print_execution_metrics(metrics);
}

/// Account for sessions that were still up when the run ended.
///
/// A session reports its duration when it *closes*, and shutdown cancels
/// the loops that would have closed it — so a run that never lost its peer
/// reported zero connected time, which is exactly the run the number is
/// most wanted from. Attributed to `ShutdownRequested`, because that is
/// what ended them.
fn close_live_sessions(registry: &SessionRegistry, metrics: &Metrics) {
    for route in registry_lock(registry).values() {
        metrics.record_session_ended(
            &DisconnectReason::ShutdownRequested,
            route.established_at.elapsed(),
        );
    }
}

/// How often a running session writes its statistics to the log.
///
/// A soak lasting days is a few hundred records — nothing against a rolling
/// file — and fine-grained enough to place a degradation in time rather
/// than only learning it happened.
const METRICS_LOG_INTERVAL: Duration = Duration::from_mins(15);

/// Write the statistics to the log every [`METRICS_LOG_INTERVAL`], forever.
///
/// The shutdown dump is the *only* record a run leaves otherwise, and it is
/// written after the run loop returns — so a worker that is killed rather
/// than asked to stop leaves nothing at all, which is precisely how an
/// unattended run under the service usually ends (`Stop-Service` terminates
/// it, ADR 0011). Writing periodically means the numbers survive however the
/// run ends, and turns a single figure into a series: successive records
/// difference into "what happened during that stretch".
///
/// Never returns; it lives in the run loop's `select!` and is dropped with
/// everything else at shutdown.
async fn log_metrics_periodically(metrics: &Metrics) {
    let mut tick = metrics_interval();
    loop {
        tick.tick().await;
        metrics.snapshot().log(true);
    }
}

/// The schedule those records keep.
///
/// `interval_at` rather than `interval`, because the latter fires
/// immediately and a snapshot of a session that has done nothing yet is
/// noise. `Delay` on a missed tick, so a loop that stalls does not repay the
/// debt as a burst of identical records once it recovers.
fn metrics_interval() -> tokio::time::Interval {
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + METRICS_LOG_INTERVAL,
        METRICS_LOG_INTERVAL,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

/// Dump the run's statistics on shutdown (FR-7.3): the human-readable
/// block to stdout, then the same numbers as one structured record for
/// log post-processing. Always on shutdown, by design — no flag to
/// forget. Everything here is local (FR-7.5).
fn print_execution_metrics(metrics: &Metrics) {
    let report = metrics.snapshot();
    println!();
    println!("{report}");
    report.log(false);
}

/// A resume notifier subscribed to the platform's resume and suspend
/// notifications, for the life of the returned subscription, with the task
/// that releases input on each suspend ([`release_on_suspend`]) running
/// beside it — and the same for the console display
/// ([`watch_for_display_off`]).
///
/// A refusal is logged, never fatal: without it a wake is still recovered
/// from, at keepalive speed rather than at once.
fn watch_power(
    control_events: &mpsc::Sender<InputControlEvent>,
) -> (
    ResumeNotifier,
    [Option<Box<dyn crossover_platform::ResumeSubscription>>; 2],
) {
    let resume = ResumeNotifier::new();
    // The wake's log line, written here on the runtime rather than on the
    // power manager's thread, where a blocking writer would stall the OS.
    tokio::spawn(crossover_core::log_resumes(resume.watch()));
    tokio::spawn(release_on_suspend(resume.watch(), control_events.clone()));
    let subscription = match resume.attach(&*crate::storage::open_resume_source()) {
        Ok(subscription) => Some(subscription),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "not watching for system resume; a session held across sleep will end \
                 only when its keepalive times out"
            );
            None
        }
    };
    (
        resume,
        [subscription, watch_for_display_off(control_events)],
    )
}

/// Subscribe to the platform's console display notifications for the life of
/// the returned subscription, with [`release_on_display_off`] running beside
/// it. A refusal is logged, never fatal.
fn watch_for_display_off(
    control_events: &mpsc::Sender<InputControlEvent>,
) -> Option<Box<dyn crossover_platform::ResumeSubscription>> {
    let display = crossover_core::DisplayNotifier::new();
    tokio::spawn(crossover_core::log_first_display_report(display.watch()));
    tokio::spawn(release_on_display_off(
        display.watch(),
        control_events.clone(),
    ));
    match display.attach(&*crate::storage::open_resume_source()) {
        Ok(subscription) => Some(subscription),
        Err(error) => {
            tracing::warn!(
                error = %error,
                "not watching the console display; a peer's control of this machine will \
                 not end when the display turns off"
            );
            None
        }
    }
}

/// Start the outbound role if an address was given: a supervised session
/// with automatic reconnect, its `SessionOptions` carrying the metrics
/// registry so its traffic is counted like the inbound side's, and woken by
/// `resume` when the machine wakes. Returns `(None, None)` for a
/// listen-only run.
fn start_outbound(
    connect: Option<&String>,
    identity: &DeviceIdentity,
    certified: &CertifiedIdentity,
    store: &TrustStore,
    session_options: &SessionOptions,
    resume: &ResumeNotifier,
) -> (
    Option<Arc<crossover_core::supervision::SupervisorHandle>>,
    Option<mpsc::Receiver<SessionEvent>>,
) {
    let Some(addr) = connect else {
        return (None, None);
    };
    println!("Maintaining an outbound session to {addr}.");
    let supervisor_config = SupervisorConfig {
        session: session_options.clone(),
        ..SupervisorConfig::default()
    };
    let (handle, events) = supervise_outbound(
        addr.clone(),
        identity.clone(),
        certified.clone(),
        Arc::new(RwLock::new(store.clone())),
        supervisor_config,
        resume.watch(),
    );
    (Some(Arc::new(handle)), Some(events))
}

/// The establishment options both roles share: the metrics they count
/// into, how a disconnect finds out whether the local wire went down (the
/// `local_link` field on session-end and connect-failure records), and what
/// this machine advertises (ADR 0016).
fn session_options(metrics: &Arc<Metrics>, advertised: FeatureFlags) -> SessionOptions {
    SessionOptions {
        metrics: Some(Arc::clone(metrics)),
        link_probe: Some(crate::storage::open_link_state_probe()),
        advertised_features: advertised,
        ..SessionOptions::default()
    }
}

/// Which driver an inbound frame belongs to — the inbound counterpart of
/// [`SendPriority`](crossover_core::SendPriority), and the same partition
/// by message type (ADR 0013 addendum, 2026-08-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundRoute {
    /// Clipboard and file traffic: the sync driver's, and nobody else's.
    Sync,
    /// Input and control-transfer traffic: the control driver's.
    Control,
    /// Display topology: the layout-sync hub's, and nobody else's
    /// (ADR 0018, [`crate::topology_sync`]).
    Topology,
    /// Neither driver claims it. Reached only by a message type this build
    /// does not know — the session layer answers or rejects everything
    /// else before it becomes an app frame. Both drivers ignore what lands
    /// here, but *ignoring* is their decision to make, not this function's,
    /// so it keeps historical delivery to both rather than being dropped by
    /// a classifier that predates its owner.
    Both,
}

/// Route one inbound frame by message type. Total by construction: every
/// arm of [`MessageType`], and the unknown, lands somewhere.
///
/// This is a driver partition, not docs/PROTOCOL.md §4's class —
/// `MessageType::class` reports that fact directly; here CONTROL-class
/// types split across `Control` (control-transfer) and `Topology` (the
/// drawn arrangement) by which driver actually wants them.
fn inbound_route(message_type: u16) -> InboundRoute {
    match MessageType::from_wire(message_type) {
        Some(
            MessageType::ClipboardOffer
            | MessageType::ClipboardAccept
            | MessageType::ClipboardDecline
            | MessageType::ClipboardData
            | MessageType::ClipboardChunk
            | MessageType::ClipboardApplied,
        ) => InboundRoute::Sync,
        Some(
            MessageType::InputBatch
            | MessageType::ReleaseAllInput
            | MessageType::ControlRequest
            | MessageType::ControlResponse
            | MessageType::ControlRelease,
        ) => InboundRoute::Control,
        // Display topology (ADR 0018): the layout-sync hub decodes both,
        // so neither driver ever sees them. Routing them to one owner is
        // also what keeps a `LayoutSync` — which can cost a config write —
        // off the clipboard driver's bulk queue.
        Some(MessageType::MonitorTopology | MessageType::LayoutSync) => InboundRoute::Topology,
        // Session-layer traffic never becomes an app frame: `dispatch_frame`
        // answers Ping, accepts Pong, and fails the session on Hello or a
        // pairing message. Listed so adding a message type is a compile
        // error here rather than a silent misroute.
        Some(
            MessageType::Hello
            | MessageType::Ping
            | MessageType::Pong
            | MessageType::PairingStart
            | MessageType::PairingConfirm,
        )
        | None => InboundRoute::Both,
    }
}

/// Session lifecycle and inbound frames routed to the clipboard and
/// input-control drivers. The session id travels with every event:
/// clipboard sync is session-agnostic (FR-5.4), but the control driver
/// binds to one session and drops the rest (FR-5.1), so it must know which
/// session each frame arrived on.
#[derive(Clone)]
struct SessionFanout {
    sync: mpsc::Sender<SyncEvent>,
    control: mpsc::Sender<InputControlEvent>,
    /// Where display-topology frames and the session lifecycle go
    /// (ADR 0018): a queue of its own, so a `LayoutSync` — which can cost
    /// a config write — never rides the clipboard driver's bulk path and
    /// never waits on it.
    topology: mpsc::Sender<TopologyEvent>,
    metrics: Option<Arc<Metrics>>,
    /// Where the `file_receive` grant is read from when a session comes up
    /// or goes away (ADR 0015). The store on disk, not a cached copy: it
    /// is edited by a *different* process (`crossover peers allow-files`).
    storage: Arc<dyn SecureStorage>,
    /// Live sessions, so the grant is judged over every peer that could
    /// send a file rather than only the one that just connected.
    registry: SessionRegistry,
    /// Whether this run has a spool at all.
    spool_open: bool,
}

impl SessionFanout {
    /// Deliver to both drivers **concurrently**, never one behind the other.
    ///
    /// For what genuinely concerns both: the session lifecycle, and the
    /// unknown message type neither driver claims. Frames belonging to one
    /// driver are routed there instead (see [`frame`](Self::frame)).
    ///
    /// Sequential delivery makes the first driver's backpressure the second
    /// driver's latency. That is exactly backwards here: the clipboard driver
    /// is the one that parks under bulk backpressure, and the control driver
    /// is the one that releases held input. Awaiting the clipboard send first
    /// would gate the release-all-input path behind a stalled transfer — a
    /// stuck key after disconnect, which CLAUDE.md ranks release-blocking.
    ///
    /// `join!` polls both in this task, so neither can gate the other. A full
    /// channel still delays *its own* driver, as it must.
    ///
    /// **Not cancel-safe**: cancelled mid-`join!` this can leave one driver
    /// notified and the other not. Every caller either runs to completion or
    /// is cancelled only at process shutdown, where both drivers are going
    /// away regardless and the asymmetry is unobservable. Do not put it in a
    /// `select!` branch without revisiting that.
    async fn fan_out(&self, sync: SyncEvent, control: InputControlEvent) {
        let (sync_sent, control_sent) =
            tokio::join!(self.sync.send(sync), self.control.send(control));
        let _ = sync_sent;
        let _ = control_sent;
    }

    /// A session came up.
    ///
    /// Takes the whole [`SessionInfo`] rather than the id alone because the
    /// layout-sync hub needs the peer's identity to know which pair a
    /// layout may describe (ADR 0018) — and because that is the one moment
    /// it is in hand.
    async fn established(&self, info: &crossover_core::SessionInfo) {
        let session = info.session_id;
        // Before the fan-out, not after: `SessionEstablished` makes the
        // clipboard driver re-read and re-announce, and that read is judged
        // against these grants. Published afterwards, a granted peer's
        // reconnect would meet the engine's closed default and its
        // re-announcement would be refused. The session is already in the
        // registry, so the grants include it.
        self.publish_clipboard_grants().await;
        // The input grant for this session's peer, before the control
        // driver hears of the session, for the reason the clipboard grants
        // go first: nothing about the session may be judged against a
        // closed default it was never meant to meet (ADR 0021).
        let grant = input_grant(&*self.storage, info.peer_fingerprint);
        let _ = self
            .control
            .send(InputControlEvent::InputGrant { session, grant })
            .await;
        self.fan_out(
            SyncEvent::SessionEstablished,
            InputControlEvent::SessionEstablished { session },
        )
        .await;
        // Post-Hello, the same moment the file policies are published: the
        // peer now knows what this machine has attached and, if there is
        // one, the arrangement it is crossing by.
        let _ = self
            .topology
            .send(TopologyEvent::SessionEstablished {
                session,
                peer_device: info.peer_device_id,
                peer_name: info.peer_device_name.clone(),
            })
            .await;
        // Immediately, not on the next poll: a file copied in the first
        // seconds of a session would otherwise be refused for a permission
        // the user has actually granted.
        self.publish_file_policy().await;
    }

    async fn lost(&self, session: Uuid) {
        self.fan_out(
            SyncEvent::SessionLost,
            InputControlEvent::SessionLost { session },
        )
        .await;
        let _ = self
            .topology
            .send(TopologyEvent::SessionLost { session })
            .await;
        self.publish_clipboard_grants().await;
        self.publish_file_policy().await;
    }

    /// Tell the clipboard driver what the trust store currently grants for
    /// text and images in each direction (docs/SECURITY.md §4).
    async fn publish_clipboard_grants(&self) {
        let live = live_peer_fingerprints(&self.registry);
        let (send, receive) = clipboard_grants(&*self.storage, &live);
        let _ = self
            .sync
            .send(SyncEvent::ClipboardGrants { send, receive })
            .await;
        // What every live peer can install travels with the grants, and
        // for the same reason: the reconnect re-announcement is judged
        // against it (ADR 0016).
        let formats = peer_image_formats(&live_peer_sessions(&self.registry));
        let _ = self.sync.send(SyncEvent::PeerImageFormats(formats)).await;
    }

    /// Tell the clipboard driver what the trust store and the negotiated
    /// sessions currently say about receiving and sending files (ADR 0015).
    async fn publish_file_policy(&self) {
        let live = live_peer_fingerprints(&self.registry);
        let receive_policy = file_receive_policy(self.spool_open, &*self.storage, &live);
        let _ = self
            .sync
            .send(SyncEvent::FileReceivePolicy(receive_policy))
            .await;

        let live_sessions = live_peer_sessions(&self.registry);
        let send_policy = file_send_policy(&*self.storage, &live_sessions);
        let _ = self.sync.send(SyncEvent::FileSendPolicy(send_policy)).await;
    }

    /// Hand one inbound frame to the driver it belongs to — and only that
    /// one (ADR 0013 addendum, 2026-08-19).
    ///
    /// Broadcasting was simpler, but it made every frame's delivery wait on
    /// *both* queues, so an inbound `ControlRequest` had to be accepted by
    /// the clipboard driver — which discards it — before this call returned
    /// and the session's serial frame pump could move on. Under a saturated
    /// bulk path that wait was 4.7 s on hardware, and it applied to the
    /// 125 Hz input stream too. Routing by type removes the wait and the
    /// clone of every bulk payload for a driver that threw it away.
    ///
    /// Same-driver order is unchanged: one frame is delivered before the
    /// next is classified, so each driver still sees its own traffic in
    /// exactly arrival order (ADR 0005's transaction state machine and the
    /// input sequence both depend on that).
    async fn frame(&self, session: Uuid, frame: crossover_protocol::RawFrame) {
        // Count input events injected from the peer at the point they
        // arrive; the network layer already counts the frames, this adds
        // the events inside them (total and how many were keys).
        if frame.message_type == MessageType::InputBatch.wire()
            && let Some(metrics) = &self.metrics
            && let Some((total, keys)) = input_counts(&frame.payload)
        {
            metrics.record_input_received(total, keys);
        }

        match inbound_route(frame.message_type) {
            InboundRoute::Sync => {
                let _ = self.sync.send(SyncEvent::Frame(frame)).await;
            }
            InboundRoute::Control => {
                let _ = self
                    .control
                    .send(InputControlEvent::Frame { session, frame })
                    .await;
            }
            InboundRoute::Topology => {
                let _ = self
                    .topology
                    .send(TopologyEvent::Frame { session, frame })
                    .await;
            }
            InboundRoute::Both => {
                self.fan_out(
                    SyncEvent::Frame(frame.clone()),
                    InputControlEvent::Frame { session, frame },
                )
                .await;
            }
        }
    }
}

/// Count the events in an encoded input batch: total, and how many are
/// key events. `None` if the payload does not decode — the network layer
/// still counts the frame, so a malformed batch is not lost here, only
/// its per-event detail.
fn input_counts(payload: &[u8]) -> Option<(u64, u64)> {
    let batch = InputBatch::decode_payload(payload).ok()?;
    let total = batch.events.len() as u64;
    let keys = batch
        .events
        .iter()
        .filter(|event| matches!(event, WireInputEvent::Key { .. }))
        .count() as u64;
    Some((total, keys))
}

/// The drivers' commands, merged and split by priority class (ADR 0013).
///
/// Two lanes, not one queue with a tag: the mux *awaits* delivery into each
/// session's queue, so a single task draining both classes would let one
/// saturated Background path stall High traffic for every session — the
/// head-of-line block moved upstream rather than removed. Each lane gets its
/// own mux task, and only the Background one ever waits on bulk.
struct ClassifiedCommands {
    high: mpsc::Receiver<SessionCommand>,
    background: BudgetedReceiver<SessionCommand>,
}

/// Fold every driver's already-classified command lanes into one merged pair.
///
/// **One forwarder task per source lane, never per source.** A task that read
/// a driver's two lanes together would serialize them: parked handing a bulk
/// command downstream, it could not pick up that driver's next High command —
/// so a fail-closed `TerminateSession` emitted during a stalled transfer
/// would sit behind the very bulk that stalled it. Two single-class tasks per
/// source have nothing to serialize; each waits only on its own class.
///
/// Classification is a pure function of the message type, so re-running it on
/// the merged sender maps each lane onto the matching lane, never across.
fn merge_command_lanes(sources: impl IntoIterator<Item = CommandReceiver>) -> ClassifiedCommands {
    let (merged_tx, merged_rx) = command_lanes();
    for source in sources {
        let (mut source_high, mut source_background) = source.into_lanes();

        let high_tx = merged_tx.clone();
        tokio::spawn(async move {
            while let Some(command) = source_high.recv().await {
                if high_tx.send(command).await.is_err() {
                    break;
                }
            }
        });

        let background_tx = merged_tx.clone();
        tokio::spawn(async move {
            while let Some(command) = source_background.recv().await {
                // Hold this hop's byte budget until the next hop has taken
                // the command, so the two bounds cannot both be spent on the
                // same bytes.
                let (command, hold) = command.into_parts();
                let delivered = background_tx.send(command).await.is_ok();
                drop(hold);
                if !delivered {
                    break;
                }
            }
        });
    }
    let (high, background) = merged_rx.into_lanes();
    ClassifiedCommands { high, background }
}

/// Build the seamless wiring for a run that has an arrangement — implicit
/// (ADR 0009's side, expressed as a drawn layout per ADR 0018) or explicit
/// (a drawn `[layout]`): the [`SeamlessInputs`] the control driver takes,
/// the derived map for the startup log, and the edge detector plus its
/// crossing stream to spawn once the control driver is up.
///
/// All-`None` for an explicit-only run, no layout at all, a display that
/// will not enumerate, or a drawn layout that does not describe this
/// machine (below).
///
/// **The implicit path derives from geometry alone**
/// ([`implicit_crossing_source`]), so nothing about what the platform can
/// or cannot *name* decides whether seamless transfer runs. That matters
/// here rather than only in core: a display adapter the OS declines to name
/// is ordinary hardware, and the side model has worked on it since Phase 5.
/// The only way this turns seamless off is the display refusing to report
/// its monitors at all.
///
/// **The explicit path matches by device string**
/// ([`explicit_crossing_source`]) — that is the mechanism, not a cost — and
/// one thing is checked before it is trusted at all.
///
/// # The stale-device rule, at this branch's stage
///
/// A drawn layout names two machines. A layout left behind by a **previous
/// pairing** names two machines that are not this pair, and ADR 0018 says
/// such a layout is rejected with a diagnostic and treated as no layout:
/// seamless off, explicit control intact. The repair is redrawing after the
/// new pairing, never a guess about whose rectangles were whose.
///
/// What is checkable *here* is the half that needs no peer: **this run's
/// own device id must appear in the layout.** Config load already checked
/// the layout is a well-formed arrangement of the pair its own bytes imply
/// ([`crate::config::RunConfig::merge`]), so what is left is whether that
/// pair is *ours* — and only one end of it is knowable before a session
/// exists.
///
/// A layout naming this machine but the **wrong peer** therefore survives
/// this check, and it is worth being exact about what that costs, because
/// it is less than it sounds. Crossings still fire on the seams the user
/// drew, and control still transfers to whichever peer this run is
/// actually connected to: the session decides that, not the layout. What
/// degrades is **placement**, and only on the far side — the entry point
/// names a monitor belonging to a machine that is not the one receiving
/// it, so the receiver cannot honour the id, falls back to its
/// desktop-bounds edge, and warns once per crossing (docs/PROTOCOL.md
/// §6.1). Noisy and wrong-looking, never a lost or divided grant. The
/// check that catches it needs the peer's identity, so it lands with
/// layout sync, where the full [`crossover_topology::DevicePair`] test
/// belongs.
type EdgeWiring = (EdgeDetectDriver, mpsc::Receiver<EdgeCrossing>);
struct Seamless {
    inputs: SeamlessInputs,
    /// The arrangement as derived at startup, for the log line — the very
    /// map the detector begins with, not a second derivation of it.
    map: Arc<CrossingMap>,
    wiring: EdgeWiring,
    /// Where an adopted arrangement is published so this run's crossings
    /// change without a restart (ADR 0018's persist-**publish**-report).
    /// `Some` only for a drawn arrangement: an implicit (side-model) run
    /// has no drawn layout for a publication to replace, so adoption there
    /// persists and reports but takes effect at the next start — see
    /// `topology_sync::TopologySync::take`.
    publisher: Option<watch::Sender<LiveLayout>>,
}

fn build_seamless(
    layout_source: Option<&LayoutSource>,
    local: DeviceId,
    display: &Arc<dyn DisplayInfo>,
) -> Option<Seamless> {
    let mut publisher = None;
    let source = match layout_source? {
        LayoutSource::Implicit(side) => implicit_crossing_source(*side, local),
        LayoutSource::Explicit(layout) => {
            if layout.monitors_for(local).next().is_none() {
                tracing::warn!(
                    revision = layout.revision(),
                    origin = %layout.origin(),
                    "seamless: the drawn layout places no screen for this machine — it belongs to \
                     a different pairing; edge transfer is off"
                );
                println!(
                    "Seamless edge transfer off: the drawn layout describes other machines. \
                     Redraw it with `crossover layout` after pairing. Explicit control (`c` / \
                     `r`) still works."
                );
                return None;
            }
            // A drawn arrangement can be replaced while the run is live —
            // the peer draws one at the other desk and this machine adopts
            // it — so the source reads the layout from a `watch` rather
            // than capturing it, and the hub owns the sending half
            // (ADR 0018).
            let (sender, layouts) = watch::channel(LiveLayout {
                publication: 0,
                layout: layout.clone(),
            });
            publisher = Some(sender);
            live_crossing_source(layouts, local)
        }
    };
    // One derivation at startup, through the same source the detector
    // re-derives with — so there is a single derivation path rather than a
    // startup copy that could drift from it — and its result *is* the
    // detector's initial map and the startup log's subject.
    let live = match source.read(&**display) {
        Ok(live) => live,
        Err(error) => {
            tracing::warn!(
                %error,
                "seamless: the display would not enumerate its monitors; edge transfer is off"
            );
            println!(
                "Seamless edge transfer off: the display could not be enumerated. Explicit \
                 control (`c` / `r`) still works."
            );
            return None;
        }
    };
    let initial = source.derive_current(&live);
    let map = Arc::clone(&initial.map);
    let (edge_driver, edge_mode, crossings_rx) = edge_detect(
        Arc::clone(display),
        initial,
        source.clone(),
        EDGE_POLL_INTERVAL,
    );
    Some(Seamless {
        inputs: SeamlessInputs {
            crossings: source,
            display: Arc::clone(display),
            edge_mode,
        },
        map,
        wiring: (edge_driver, crossings_rx),
        publisher,
    })
}

/// Run the edge detector and forward its crossings into the control driver
/// as leave/return events (ADR 0009).
fn spawn_edge_wiring(
    edge_driver: EdgeDetectDriver,
    mut crossings: mpsc::Receiver<EdgeCrossing>,
    control_events: mpsc::Sender<InputControlEvent>,
) {
    tokio::spawn(edge_driver.run());
    tokio::spawn(async move {
        while let Some(crossing) = crossings.recv().await {
            // The generation rides along so the control driver can drop a
            // crossing whose control state has since changed (ADR 0009).
            // The crossing itself travels whole — destination, position and
            // the revision it was derived under — because it is already
            // everything a wire `EntryPoint` needs (ADR 0018); nothing on
            // the way in re-derives or re-addresses it.
            let event = match crossing.kind {
                CrossingKind::Leave => InputControlEvent::EdgeLeave {
                    crossing: crossing.crossing,
                    generation: crossing.generation,
                },
                CrossingKind::Return => InputControlEvent::EdgeReturn {
                    crossing: crossing.crossing,
                    generation: crossing.generation,
                },
            };
            if control_events.send(event).await.is_err() {
                break;
            }
        }
    });
}

/// Log the primary display's geometry and the crossings the configured
/// arrangement actually produces, at startup (ADR 0009, ADR 0018) — both
/// structured (FR-7.3) and as a human line, so a soak report records what
/// each machine ran with.
///
/// `map` is the arrangement **as derived against this machine's real
/// screens**, or `None` when there is no arrangement or it could not be
/// derived. That distinction is the point of logging the derived spans
/// rather than the configuration: a `--left` run and a drawn layout used to
/// print a side or a revision, neither of which says whether any seam
/// exists. A layout naming a screen this machine no longer has produces no
/// spans, and the difference between "seamless is configured" and "seamless
/// can currently cross" is exactly what a report of a transfer that did not
/// happen needs to settle.
fn log_display_and_edge(
    display: &dyn DisplayInfo,
    layout_source: Option<&LayoutSource>,
    map: Option<&CrossingMap>,
) {
    let screen = match display.desktop_bounds() {
        Ok(screen) => screen,
        Err(error) => {
            tracing::warn!(error = %error, "could not read the desktop geometry at startup");
            println!("Desktop: unavailable ({error}).");
            return;
        }
    };
    let Some(map) = map else {
        // The console gets the same two-way split the log does, for a
        // sharper reason than tidiness: when an arrangement *was*
        // configured, `build_seamless` has already printed the specific
        // reason it could not be applied — a display that would not
        // enumerate, a layout belonging to another pairing. Following that
        // with "draw an arrangement with `crossover layout`" tells a user
        // who has one that they have none, contradicting the line directly
        // above it. So the generic guidance prints only when there is
        // genuinely nothing configured; otherwise the specific reason
        // already on screen stands alone.
        let reason = match layout_source {
            None => "no arrangement is configured",
            Some(_) => "the configured arrangement could not be applied",
        };
        tracing::info!(
            width = screen.width,
            height = screen.height,
            arrangement = layout_source.map_or("none".to_owned(), LayoutSource::summary),
            "virtual desktop; seamless transfer disabled: {reason}"
        );
        if layout_source.is_none() {
            println!(
                "Desktop: {}x{} (all monitors). Seamless edge transfer off — draw an \
                 arrangement with `crossover layout`, or pass the deprecated --left/--right.",
                screen.width, screen.height,
            );
        } else {
            println!(
                "Desktop: {}x{} (all monitors). Seamless edge transfer off — see the reason \
                 above.",
                screen.width, screen.height,
            );
        }
        return;
    };
    let spans = map.describe_spans();
    tracing::info!(
        width = screen.width,
        height = screen.height,
        arrangement = layout_source.map_or("none".to_owned(), LayoutSource::summary),
        revision = map.revision(),
        crossings = spans,
        span_count = map.span_count(),
        "virtual desktop and the crossings this arrangement gives it"
    );
    if map.is_inert() {
        println!(
            "Desktop: {}x{} (all monitors). Seamless: {} is configured but no screen here \
             crosses anywhere — {spans}.",
            screen.width,
            screen.height,
            layout_source.map_or("an arrangement".to_owned(), LayoutSource::summary),
        );
    } else {
        println!(
            "Desktop: {}x{} (all monitors). Seamless: {} crossing span(s) — {spans}.",
            screen.width,
            screen.height,
            map.span_count(),
        );
    }
}

/// Surface control-transfer state changes as they happen. Every failed or
/// ended transfer is user-visible here (NFR-3), both on the console and in the
/// log — the latter matters because the service-launched worker is headless, so
/// the `println!` alone goes to `NUL` (ADR 0011) and the soak log would
/// otherwise show no control transfers at all.
async fn print_control_notices(mut notices: mpsc::Receiver<ControlNotice>, metrics: Arc<Metrics>) {
    while let Some(notice) = notices.recv().await {
        count_control_notice(&metrics, notice);
        let message = describe_notice(notice);
        tracing::info!(?notice, "control: {message}");
        println!("{message}");
    }
}

/// Tally a control-transfer notice into the metrics registry. The notice
/// stream is the app's window onto the control engine's decisions, so the
/// control counters are sourced here rather than reaching into the engine.
fn count_control_notice(metrics: &Metrics, notice: ControlNotice) {
    use crossover_core::control::ControlEndReason;

    match notice {
        ControlNotice::RequestSent => metrics.record_control_request(),
        ControlNotice::RequestDenied(_) => metrics.record_control_denied(),
        ControlNotice::RequestTimedOut => metrics.record_control_timeout(),
        ControlNotice::ControlGained => metrics.record_control_gained(),
        ControlNotice::PeerTookControl => metrics.record_control_given(),
        ControlNotice::ControlEnded(ControlEndReason::HandedBack) => {
            metrics.record_control_handback();
        }
        ControlNotice::ControlEnded(ControlEndReason::CaptureLost) => metrics.record_capture_loss(),
        ControlNotice::PeerControlRevoked => metrics.record_control_revocation(),
        // The remaining notices (blocked requests, cancellations,
        // disconnect-driven ends, peer releases) have no dedicated counter.
        _ => {}
    }
}

/// One-line human phrasing for a control notice.
fn describe_notice(notice: ControlNotice) -> String {
    use crossover_core::control::{ControlEndReason, RequestBlocked};

    match notice {
        ControlNotice::RequestSent => "Requesting control of the peer…".to_owned(),
        ControlNotice::RequestBlocked(RequestBlocked::NoSession) => {
            "Cannot take control: no session with the peer yet.".to_owned()
        }
        ControlNotice::RequestBlocked(RequestBlocked::PeerHoldsControl) => {
            "Cannot take control: the peer is controlling this machine (release first).".to_owned()
        }
        ControlNotice::RequestBlocked(RequestBlocked::AlreadyControlling) => {
            "Already controlling the peer.".to_owned()
        }
        ControlNotice::RequestBlocked(RequestBlocked::RequestPending) => {
            "A control request is already pending.".to_owned()
        }
        ControlNotice::RequestDenied(crossover_protocol::control::DenyReason::Busy) => {
            "The peer denied control (Busy): it is busy, or showing a sign-in or UAC screen \
             it will not let this machine drive. Try again shortly."
                .to_owned()
        }
        ControlNotice::RequestDenied(reason) => {
            format!("The peer denied control ({reason:?}).")
        }
        ControlNotice::RequestTimedOut => "Control request timed out; still local.".to_owned(),
        ControlNotice::ControlGained => {
            "You now control the peer. Move the mouse; press 'r' to hand back.".to_owned()
        }
        ControlNotice::ControlEnded(ControlEndReason::HandedBack) => {
            "Control handed back to the peer.".to_owned()
        }
        ControlNotice::ControlEnded(ControlEndReason::Cancelled) => {
            "Control request cancelled.".to_owned()
        }
        ControlNotice::ControlEnded(ControlEndReason::Revoked) => {
            "The peer revoked your control.".to_owned()
        }
        ControlNotice::ControlEnded(ControlEndReason::Disconnected) => {
            "Control ended: session lost.".to_owned()
        }
        ControlNotice::ControlEnded(ControlEndReason::CaptureLost) => {
            "Control ended: local input capture was lost (failing closed).".to_owned()
        }
        ControlNotice::PeerTookControl => {
            "The peer is now controlling this machine. Press 'r' to revoke.".to_owned()
        }
        ControlNotice::PeerReleasedControl => "The peer released control.".to_owned(),
        ControlNotice::PeerControlRevoked => {
            "Revoked the peer's control of this machine.".to_owned()
        }
        ControlNotice::PeerControlLostOnDisconnect => {
            "The peer's control ended with the session; input released.".to_owned()
        }
        ControlNotice::PeerControlLostToDesktop => {
            "The peer's control ended: this machine's desktop switched to a secure prompt \
             (e.g. UAC); input released."
                .to_owned()
        }
        ControlNotice::PeerControlLostToDisplayOff => {
            "The peer's control ended: this machine's display turned off; input released."
                .to_owned()
        }
        ControlNotice::PeerControlReclaimedLocally => {
            "Reclaimed control: local input detected on this machine; input released, \
             neither machine now controls the other."
                .to_owned()
        }
        ControlNotice::PeerRequestNotPermitted => {
            "The peer asked to control this machine and was refused: it holds no input \
             grant here (`crossover peers allow-input`)."
                .to_owned()
        }
        ControlNotice::PeerRequestRefusedToDesktop => {
            "The peer asked to control this machine and was refused: a secure screen \
             (sign-in or UAC) is up that this machine does not let that peer drive."
                .to_owned()
        }
        ControlNotice::PeerInputFiltered => {
            "The peer sent input of a kind it is not granted on this machine; it was \
             dropped (`crossover peers` shows its grants)."
                .to_owned()
        }
        ControlNotice::PeerControlNotPermitted => {
            "The peer's control of this machine ended: its input grant was withdrawn; \
             input released."
                .to_owned()
        }
    }
}

/// Read console commands until the user quits. On EOF (no interactive
/// terminal — e.g. `crossover run > log`) it pends forever, so the
/// non-interactive soak usage still relies on Ctrl-C rather than exiting
/// the moment stdin closes.
async fn console_loop(control: &mpsc::Sender<InputControlEvent>) {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => match console::parse(&line) {
                Some(ConsoleCommand::TakeControl) => {
                    let _ = control.send(InputControlEvent::RequestControl).await;
                }
                Some(ConsoleCommand::Release) => {
                    let _ = control.send(InputControlEvent::ReleaseControl).await;
                }
                Some(ConsoleCommand::Help) => println!("{}", console::HELP),
                Some(ConsoleCommand::Quit) => return,
                None => {
                    if !line.trim().is_empty() {
                        println!("{}", console::HELP);
                    }
                }
            },
            // EOF or a read error: stop reading, but do not trigger
            // shutdown — leave that to Ctrl-C so piped runs are unaffected.
            Ok(None) | Err(_) => std::future::pending().await,
        }
    }
}

/// How to reach one live session: its frame sink, its kill switch when it
/// has one (inbound sessions do; the outbound supervisor has no per-session
/// kill), and the peer's pinned fingerprint so revocation can find and
/// terminate it (ADR 0010).
#[derive(Clone)]
struct SessionRoute {
    sink: FrameSink,
    kill: Option<watch::Sender<bool>>,
    peer_fingerprint: SpkiFingerprint,
    /// Capabilities negotiated for this session (`SessionInfo::features`,
    /// docs/PROTOCOL.md §3.1) — what `file_send_policy` reads to judge
    /// `FILE_CLIPBOARD` the same way `file_receive_policy` reads the trust
    /// store (ADR 0015).
    features: FeatureFlags,
    /// When this session was established, so a session still live at
    /// shutdown can still report how long it lasted (`close_live_sessions`).
    established_at: Instant,
}

/// Where a session's outbound frames go. Cloned out from under the
/// registry lock before any `.await`, so sends never hold it.
///
/// Both variants classify the frame into the session's High/Background
/// lanes on the way in (ADR 0013), so the priority split survives this hop
/// as well as the mux's.
#[derive(Clone)]
enum FrameSink {
    /// An accepted inbound session: frames queue to its writer task.
    Inbound(OutboundSender),
    /// The supervised outbound session: frames go through the handle,
    /// which targets whatever session is currently established.
    Outbound(Arc<crossover_core::supervision::SupervisorHandle>),
}

impl FrameSink {
    async fn deliver(&self, message_type: u16, payload: Vec<u8>) {
        match self {
            Self::Inbound(tx) => {
                let _ = tx.send(message_type, payload).await;
            }
            Self::Outbound(handle) => {
                let _ = handle.send(message_type, payload).await;
            }
        }
    }
}

/// Retire a dead session's send path — **synchronously, and before any
/// other teardown step.**
///
/// Dropping the receiver is the only thing that closes the session's
/// Background byte budget, and closing that budget is the only thing that
/// unparks everything queued behind it: the mux's bulk task, the merge
/// forwarder, and finally the driver itself, which is parked mid-`execute`
/// and therefore not draining its own event channel.
///
/// Every later teardown step *depends* on that. `drain.await` and
/// `SessionFanout::lost` both push into the drivers' bounded event channels,
/// so with the budget still held they wait on a driver that is waiting on
/// them — a cycle that runs: teardown → driver event channel → driver
/// command lane → merge forwarder → merged lane → mux → session lane →
/// released only by this drop. A trusted-but-hostile peer that floods the
/// clipboard and then stops reading could park the accept loop there
/// permanently: no new sessions, no input, restart required.
///
/// Removing the registry entry belongs here too, and is likewise
/// synchronous: it stops the mux routing anything else at a session that no
/// longer exists.
fn retire_session_route(
    outbound: crossover_core::OutboundReceiver,
    registry: &SessionRegistry,
    session_id: Uuid,
) {
    drop(outbound);
    registry_lock(registry).remove(&session_id);
}

/// Everything an ended session needs done, **in the order it must be done
/// in**. One function so the order is reviewable in one place and guarded by
/// one test, rather than living as loose statements a tidy-up can reorder.
///
/// The order is not a preference:
///
/// 1. `retire_session_route` — synchronous, and first. Until the receiver
///    drops, the session's byte budget is held and everything queued behind
///    it stays parked, including the drivers.
/// 2. drop the event sender, then wait for the drain task. It calls
///    `SessionFanout::frame`, which pushes into the drivers' bounded event
///    channels — so it can only finish once step 1 has unparked them.
/// 3. fan the loss out, which pushes into those same channels, and which
///    releases held input on the control driver (FR-4.4).
///
/// Steps 2 and 3 both wait on drivers that step 1 releases. Doing either
/// first closes a cycle that parks the accept loop permanently — see
/// `retire_session_route` for the full chain.
async fn finish_session(
    outbound: crossover_core::OutboundReceiver,
    registry: &SessionRegistry,
    session_id: Uuid,
    events_tx: mpsc::Sender<SessionEvent>,
    drain: tokio::task::JoinHandle<()>,
    fanout: &SessionFanout,
) {
    retire_session_route(outbound, registry, session_id);
    drop(events_tx);
    let _ = drain.await;
    fanout.lost(session_id).await;
}

/// Every live session keyed by its locally generated id, so a command
/// can be routed to exactly the session the driver named (control/input)
/// or broadcast to all (clipboard, FR-5.4).
type SessionRegistry = Arc<std::sync::Mutex<std::collections::HashMap<Uuid, SessionRoute>>>;

fn registry_lock(
    registry: &SessionRegistry,
) -> std::sync::MutexGuard<'_, std::collections::HashMap<Uuid, SessionRoute>> {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Which of the live sessions belong to a peer that is no longer trusted —
/// a session whose pinned fingerprint is absent from the current store
/// (ADR 0010). Pure, so it is unit-tested; the wiring is integration.
fn revoked_session_ids(live: &[(Uuid, SpkiFingerprint)], trust: &TrustStore) -> Vec<Uuid> {
    live.iter()
        .filter(|(_, fingerprint)| trust.find_by_fingerprint(*fingerprint).is_none())
        .map(|(id, _)| *id)
        .collect()
}

/// Fingerprints of every peer with a live session — everyone who could
/// send this machine a file right now.
fn live_peer_fingerprints(registry: &SessionRegistry) -> Vec<SpkiFingerprint> {
    registry_lock(registry)
        .values()
        .map(|route| route.peer_fingerprint)
        .collect()
}

/// Fingerprint plus negotiated features of every peer with a live
/// session — everyone this machine could send a file *to* right now, and
/// what each one's `Hello` said about receiving one (`file_send_policy`,
/// ADR 0015).
fn live_peer_sessions(registry: &SessionRegistry) -> Vec<(SpkiFingerprint, FeatureFlags)> {
    registry_lock(registry)
        .values()
        .map(|route| (route.peer_fingerprint, route.features))
        .collect()
}

/// What the trust store grants for text and images right now:
/// `(clipboard_send, clipboard_receive)` (docs/SECURITY.md §4, T9).
///
/// Judged over **all** live peers, for the reason [`file_receive_policy`]
/// is: the engine is session-agnostic, so a grant it cannot attribute to
/// one peer must hold for every peer it might reach. No live peer, or a
/// store that will not load, is `Denied` both ways — a transient read
/// failure must never *open* a clipboard to a peer. Both grants default
/// **on** at pairing (`PeerPermissions::FULL`), so for a pair nobody has
/// restricted this is `Allowed` both ways, as it always behaved.
fn clipboard_grants(
    storage: &dyn SecureStorage,
    live: &[SpkiFingerprint],
) -> (ClipboardGrant, ClipboardGrant) {
    const CLOSED: (ClipboardGrant, ClipboardGrant) =
        (ClipboardGrant::Denied, ClipboardGrant::Denied);
    if live.is_empty() {
        return CLOSED;
    }
    let Ok(trust) = TrustStore::load(storage) else {
        return CLOSED;
    };
    let grant = |allowed: fn(&PeerPermissions) -> bool| {
        let granted = live.iter().all(|fingerprint| {
            trust
                .find_by_fingerprint(*fingerprint)
                .is_some_and(|peer| allowed(&peer.permissions()))
        });
        if granted {
            ClipboardGrant::Allowed
        } else {
            ClipboardGrant::Denied
        }
    };
    (
        grant(|permissions| permissions.clipboard_send),
        grant(|permissions| permissions.clipboard_receive),
    )
}

/// What `fingerprint`'s peer may do to this machine's input (ADR 0021):
/// the `keyboard` and `mouse` flags on this machine's record of it, and the
/// secure-desktop grants `sign_in_screen` and `elevation_prompt` (ADR
/// 0024), each mapped from its own stored flag and nothing else. Judged
/// for one peer, because the control engine knows which session asks —
/// unlike the clipboard grants, which must hold for every live peer. An
/// unknown peer, or a store that will not load, grants nothing.
fn input_grant(storage: &dyn SecureStorage, fingerprint: SpkiFingerprint) -> InputGrant {
    let Ok(trust) = TrustStore::load(storage) else {
        return InputGrant::default();
    };
    trust
        .find_by_fingerprint(fingerprint)
        .map_or_else(InputGrant::default, |peer| {
            let permissions = peer.permissions();
            InputGrant {
                keyboard: permissions.keyboard,
                mouse: permissions.mouse,
                sign_in_screen: permissions.sign_in_screen,
                elevation_prompt: permissions.elevation_prompt,
            }
        })
}

/// Whether peer files may be received right now (ADR 0015).
///
/// Fail-closed at every step, and deliberately judged over **all** live
/// peers rather than one: clipboard sync is session-agnostic (FR-5.4), so
/// the engine cannot tell which peer an offer came from, and a permission
/// that cannot be attributed must not be granted. With one peer — the
/// two-machine scope — this is simply that peer's grant; with two, an
/// ungranted peer closes the door for both, which is the honest answer
/// until the clipboard engine becomes session-aware.
///
/// A store that will not load is `Denied` rather than an error: the
/// revocation poll has the same policy, and a transient read failure must
/// never *open* a write surface.
fn file_receive_policy(
    spool_open: bool,
    storage: &dyn SecureStorage,
    live: &[SpkiFingerprint],
) -> FileReceive {
    if !spool_open {
        return FileReceive::Unsupported;
    }
    if live.is_empty() {
        return FileReceive::Denied;
    }
    let Ok(trust) = TrustStore::load(storage) else {
        return FileReceive::Denied;
    };
    let granted = live.iter().all(|fingerprint| {
        trust
            .find_by_fingerprint(*fingerprint)
            .is_some_and(TrustedPeer::may_receive_files)
    });
    if granted {
        FileReceive::Allowed
    } else {
        FileReceive::Denied
    }
}

/// Whether local files may be sent to the peer right now (ADR 0015) — the
/// mirror of [`file_receive_policy`], judged from the same two inputs the
/// engine's `FileSend` gate needs: what each live session's `Hello`
/// negotiated, and what the trust store currently grants.
///
/// `NotNegotiated` unless **every** live session's `Hello` intersection
/// contains `FILE_CLIPBOARD` — an offer built for a peer that never
/// advertised it would be a content type its session cannot decode
/// (docs/PROTOCOL.md §3.1), so this has to fail closed the same way an
/// un-negotiated peer does for receiving. `Denied` unless every live peer
/// also holds `clipboard_send`; otherwise `Allowed`. Judged over **all**
/// live peers for the same session-agnostic reason `file_receive_policy`
/// is: the engine cannot address one selection at one peer, so a peer
/// that cannot take a file closes the door for everyone until the engine
/// becomes session-aware.
///
/// A store that will not load is `Denied` rather than an error, matching
/// its twin: a transient read failure must never *open* a send surface.
///
/// This does not need to know whether a blob builder is wired — the
/// driver clamps to `FileSend::Unsupported` itself when none is
/// (`clipboard_driver`'s handling of `SyncEvent::FileSendPolicy`), so this
/// function only ever answers the negotiation and permission question.
fn file_send_policy(
    storage: &dyn SecureStorage,
    live: &[(SpkiFingerprint, FeatureFlags)],
) -> FileSend {
    if live.is_empty() {
        return FileSend::Denied;
    }
    if !live
        .iter()
        .all(|(_, features)| features.contains(FeatureFlags::FILE_CLIPBOARD))
    {
        return FileSend::NotNegotiated;
    }
    let Ok(trust) = TrustStore::load(storage) else {
        return FileSend::Denied;
    };
    let granted = live.iter().all(|(fingerprint, _)| {
        trust
            .find_by_fingerprint(*fingerprint)
            .is_some_and(|peer| peer.permissions().clipboard_send)
    });
    if granted {
        FileSend::Allowed
    } else {
        FileSend::Denied
    }
}

/// Terminate one session on revocation: fire an inbound session's kill
/// switch, or shut the outbound supervisor down (its one peer is now
/// untrusted, so stopping reconnection to it is correct). The normal
/// disconnect path then releases any held input (FR-4.4).
fn terminate_on_revocation(route: &SessionRoute) {
    match &route.sink {
        FrameSink::Inbound(_) => {
            if let Some(kill) = &route.kill {
                let _ = kill.send(true);
            }
        }
        FrameSink::Outbound(handle) => handle.shutdown(),
    }
}

/// Act on trust-store changes made while the process runs. Two jobs, one
/// re-read, because they are the same question asked of the same file.
///
/// **Revocation on *active* sessions** (ADR 0010): terminate any live
/// session whose peer is no longer trusted. New connections are already
/// rejected by the per-accept/attempt trust read; this closes the
/// active-session half of SECURITY.md §4 / T6.
///
/// **File receive and file send** (ADR 0015): `crossover peers deny-files`
/// runs in another process, and so does whatever edits `clipboard_send`,
/// so withdrawing either grant reaches a running worker here — within one
/// poll, and without waiting for a reconnect.
///
/// Never returns — runs as a branch of the foreground select.
async fn apply_trust_changes(fanout: &SessionFanout) {
    // The fan-out already holds everything the poll needs: the store, the
    // live sessions, and the two drivers' channels the policies go to.
    let SessionFanout {
        storage,
        registry,
        sync,
        control,
        spool_open,
        ..
    } = fanout;
    let spool_open = *spool_open;
    let mut ticker = tokio::time::interval(REVOCATION_POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let trust = match TrustStore::load(&**storage) {
            Ok(trust) => trust,
            // Transient read failure: keep the sessions and try next tick,
            // rather than tearing down live peers on a blip.
            Err(error) => {
                tracing::debug!(error = %error, "revocation check: trust store unreadable");
                continue;
            }
        };
        let live: Vec<(Uuid, SpkiFingerprint)> = registry_lock(registry)
            .iter()
            .map(|(id, route)| (*id, route.peer_fingerprint))
            .collect();
        let fingerprints: Vec<SpkiFingerprint> =
            live.iter().map(|(_, fingerprint)| *fingerprint).collect();
        let _ = sync
            .send(SyncEvent::FileReceivePolicy(file_receive_policy(
                spool_open,
                &**storage,
                &fingerprints,
            )))
            .await;
        let sessions = live_peer_sessions(registry);
        let _ = sync
            .send(SyncEvent::FileSendPolicy(file_send_policy(
                &**storage, &sessions,
            )))
            .await;
        let (send, receive) = clipboard_grants(&**storage, &fingerprints);
        let _ = sync
            .send(SyncEvent::ClipboardGrants { send, receive })
            .await;
        // Each live session's input grant, judged for its own peer: a
        // withdrawn grant reaches a peer controlling this machine within one
        // poll, and the engine gives the grant up or releases what it held
        // (ADR 0021).
        for (session, fingerprint) in &live {
            let grant = input_grant(&**storage, *fingerprint);
            let _ = control
                .send(InputControlEvent::InputGrant {
                    session: *session,
                    grant,
                })
                .await;
        }
        for id in revoked_session_ids(&live, &trust) {
            // Remove and terminate under the same intent; the session's own
            // teardown also removes by id (a harmless no-op) and fans out
            // the loss so input is released.
            if let Some(route) = registry_lock(registry).remove(&id) {
                tracing::warn!(session = %id, "peer revoked; terminating active session");
                terminate_on_revocation(&route);
            }
        }
    }
}

/// Is `signature`'s modification time recent enough that a poll interval's
/// worth of mtime-granularity coarseness could hide a second edit behind
/// it?
///
/// Some filesystems — network shares in particular — report a
/// modification time coarser than [`CONFIG_POLL`]: two saves landing
/// inside one such tick can carry the exact same `(mtime, len)` signature
/// [`crate::config::config_signature_at`] reads, which would otherwise
/// look unchanged forever. Forcing a re-read whenever the observed mtime
/// is still within one poll interval of *now* — every tick, for as long as
/// that holds — costs at most one redundant reload per recent edit, which
/// is cheap next to silently missing one.
fn config_recently_modified(signature: Option<(SystemTime, u64)>, now: SystemTime) -> bool {
    let Some((modified, _)) = signature else {
        return false;
    };
    now.duration_since(modified)
        .is_ok_and(|age| age < CONFIG_POLL)
}

/// Re-read `config.toml` on a ~2 s modification-time poll (ADR 0018) — the
/// mtime-gated shape beside [`apply_trust_changes`]'s unconditional reload,
/// because a re-validation here is worth skipping when nothing changed and
/// a revocation check is not.
///
/// `config.initial_signature` seeds the baseline this poll compares
/// against — see [`ConfigWatch`] for why it is captured early rather than
/// read fresh when this task starts.
///
/// # What this does *not* do: write the layout
///
/// It offers what it reads to the layout-sync hub and stops there. The hub
/// owns the state file's `layout` field, and it must, because the config
/// file is allowed to lag: a rate-bounded adoption publishes immediately
/// and writes seconds later (ADR 0018), so during that window this poll can
/// read a revision *older* than the run is crossing by. Reporting that
/// would put an arrangement the worker is not using in front of the editor,
/// and the editor numbers its next save one past everything both files have
/// seen — so a rolled-back report would let a save claim a revision this
/// machine had already adopted. The hub resolves instead, and reports only
/// what it actually holds.
///
/// # Two guards, both load-bearing
///
/// Mirroring `config`'s own module docs for the same failure at startup: a
/// file that fails to parse, or whose `[layout]` fails structural
/// validation, **keeps the last good state** and only warns *once* per
/// failure streak — an editor caught mid-save (a half-written temp file, a
/// not-yet-corrected typo) must never make the worker discard what it
/// already knows, and must not spam the log on every subsequent tick while
/// the file stays broken.
///
/// And `last_offered` gates the hand-off: only a layout that differs from
/// the one last offered is offered again. The mtime poll already re-reads
/// on every touch of the file, and `config_recently_modified` re-reads on
/// *every tick* while the file is fresh, so without this a single save
/// would be offered several times over. The hub would answer
/// `Identical` each time and do nothing, but a queue nobody needed to fill
/// is still a queue filled.
///
/// `writer` is `None` when no home directory was resolvable at startup
/// (`run`'s own warning covers that case): this task then has no heartbeat
/// to keep and simply never completes, the same as every other
/// never-ending branch of `run`'s foreground select.
///
/// Never returns — runs as a branch of the foreground select, mirroring
/// [`apply_trust_changes`].
async fn apply_config_changes(
    config: ConfigWatch,
    writer: Option<Arc<TopologyStateWriter>>,
    layout_changed: Option<mpsc::Sender<TopologyEvent>>,
) {
    let Some(writer) = writer else {
        loop {
            std::future::pending::<()>().await;
        }
    };
    let config_path = config.path;

    let mut ticker = tokio::time::interval(CONFIG_POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_signature = config.initial_signature;
    // Warn once per failure streak, not once per tick: `warned` resets the
    // moment a read succeeds again.
    let mut warned = false;
    // What was last handed to the hub, so one save is offered once.
    let mut last_offered: Option<Layout> = None;
    loop {
        ticker.tick().await;
        writer.heartbeat();

        let now = SystemTime::now();
        let signature = crate::config::config_signature_at(config_path.as_deref());
        if signature == last_signature && !config_recently_modified(signature, now) {
            continue;
        }
        last_signature = signature;

        match crate::config::load_run_config_at(config_path.as_deref()) {
            Ok(loaded) => match loaded.layout {
                Ok(layout) => {
                    warned = false;
                    if last_offered == layout {
                        continue;
                    }
                    last_offered.clone_from(&layout);
                    let Some(layout) = layout else {
                        // The file no longer names an arrangement. Nothing
                        // is offered: "stop crossing" is not something the
                        // resolver can express, and a run mid-session must
                        // not lose its crossings to a file edit it cannot
                        // resolve. It takes effect at the next start.
                        tracing::info!(
                            "topology: the config file no longer names an arrangement; this                              run keeps the one it is using until it restarts"
                        );
                        continue;
                    };
                    tracing::info!(
                        revision = layout.revision(),
                        origin = %layout.origin(),
                        "topology: config re-read picked up a changed layout"
                    );
                    if let Some(sender) = layout_changed.as_ref() {
                        let _ = sender
                            .send(TopologyEvent::LocalLayoutEdited(Box::new(layout)))
                            .await;
                    }
                }
                Err(error) => {
                    if !warned {
                        tracing::warn!(
                            error = %error,
                            "topology: config re-read has an invalid [layout]; keeping the                              last good one"
                        );
                        warned = true;
                    }
                }
            },
            Err(error) => {
                if !warned {
                    tracing::warn!(
                        error = %error,
                        "topology: config re-read failed; keeping the last good configuration"
                    );
                    warned = true;
                }
            }
        }
    }
}

/// Route driver commands to the session(s) they name: control and input
/// frames to the one session the engine addressed (FR-5.1), clipboard
/// frames broadcast (FR-5.4). Fail-closed terminations kill the named
/// session where it can be killed — the supervised outbound session has
/// no per-session kill, an accepted limitation logged when it bites.
///
/// **One task per priority lane** (ADR 0013). Delivery into a session's
/// queue is awaited, so a saturated Background path parks its own task
/// indefinitely; the High task shares nothing with it and keeps running.
fn spawn_command_mux(
    registry: SessionRegistry,
    commands: ClassifiedCommands,
    metrics: Option<Arc<Metrics>>,
) {
    let ClassifiedCommands {
        mut high,
        mut background,
    } = commands;

    let high_registry = Arc::clone(&registry);
    let high_metrics = metrics.clone();
    tokio::spawn(async move {
        while let Some(command) = high.recv().await {
            dispatch_command(&high_registry, high_metrics.as_ref(), command).await;
        }
    });
    tokio::spawn(async move {
        while let Some(command) = background.recv().await {
            let (command, hold) = command.into_parts();
            dispatch_command(&registry, metrics.as_ref(), command).await;
            // The byte budget returns here, once the command has been
            // handed to every sink — not merely dequeued.
            drop(hold);
        }
    });
}

/// Execute one driver command against the live sessions. Shared by both
/// mux lanes; the lane decides *when* it runs, never *what* it does.
async fn dispatch_command(
    registry: &SessionRegistry,
    metrics: Option<&Arc<Metrics>>,
    command: SessionCommand,
) {
    match command {
        SessionCommand::SendFrame {
            target,
            message_type,
            payload,
        } => {
            // Count input events forwarded to the peer as they pass
            // through the one place every outbound frame does.
            if message_type == MessageType::InputBatch.wire()
                && let Some(metrics) = metrics
                && let Some((total, keys)) = input_counts(&payload)
            {
                metrics.record_input_sent(total, keys);
            }
            // Collect matching sinks under the lock, then send
            // after releasing it (never hold a std Mutex over an
            // await).
            let mut sinks: Vec<FrameSink> = {
                let routes = registry_lock(registry);
                match target {
                    FrameTarget::Broadcast => routes.values().map(|r| r.sink.clone()).collect(),
                    FrameTarget::Session(id) => routes
                        .get(&id)
                        .map(|r| r.sink.clone())
                        .into_iter()
                        .collect(),
                }
            };
            // The last sink takes the payload itself. Broadcast is the
            // rare case and one session the common one, so copying a
            // multi-megabyte clipboard frame for the only recipient would
            // be pure waste (ADR 0014 makes this traffic routine).
            let Some(last) = sinks.pop() else {
                return; // no live session matches this target
            };
            for sink in sinks {
                sink.deliver(message_type, payload.clone()).await;
            }
            last.deliver(message_type, payload).await;
        }
        SessionCommand::TerminateSession { target, reason } => {
            let kills: Vec<watch::Sender<bool>> = {
                let routes = registry_lock(registry);
                match target {
                    FrameTarget::Broadcast => {
                        routes.values().filter_map(|r| r.kill.clone()).collect()
                    }
                    FrameTarget::Session(id) => routes
                        .get(&id)
                        .and_then(|r| r.kill.clone())
                        .into_iter()
                        .collect(),
                }
            };
            if kills.is_empty() {
                // No killable route: either the session already
                // ended, or it is the outbound session the
                // supervisor cannot kill per-session. Fail-closed
                // still holds — the driver emitted Terminate
                // instead of injecting — but say so (NFR-3).
                tracing::warn!(
                    error = %reason,
                    ?target,
                    "payload violation with no killable session route"
                );
            } else {
                tracing::error!(error = %reason, ?target, "terminating session on violation");
                for kill in kills {
                    let _ = kill.send(true);
                }
            }
        }
    }
}

/// The inbound role: hold one session at a time (two-machine scope), and
/// keep accepting beside it so the held session's own peer can replace it.
///
/// Without the second accept, a dialer that slept while this machine stayed
/// awake — or lost its cable, or changed docks — came back to find its
/// connection queued behind its own dead session until this side's keepalive
/// (15 s) gave up on it. Now a connection that fully authenticates as the
/// **same** pinned identity ends the held session through the ordinary
/// teardown (control ended, held input released, clipboard state voided) and
/// is adopted: within [`REPLACE_TEARDOWN_BUDGET`] of authenticating, even
/// if the old session is stuck writing to its dead socket. Anything else
/// that connects meanwhile is rejected or turned away and the held session
/// never notices (see
/// [`InboundAccept::replacement_for`], docs/SECURITY.md T24).
// Composition-root wiring: every argument is a distinct collaborator the run
// loop already owns, and bundling them into a struct would only move the list.
#[allow(clippy::too_many_arguments)]
async fn listener_loop(
    listener: Option<&SessionListener>,
    identity: &DeviceIdentity,
    certified: &CertifiedIdentity,
    storage: &Arc<dyn SecureStorage>,
    fanout: &SessionFanout,
    registry: &SessionRegistry,
    metrics: &Arc<Metrics>,
    // The same options the outbound role establishes with: the inbound
    // role needs the same link diagnostic — a dropped local wire ends both
    // directions at once, and the listener's log was just as misleading
    // during the incident — and advertises the same capabilities.
    options: &SessionOptions,
    // System resumes: a session this side holds across its own sleep is
    // ended at once, freeing the one-at-a-time accept loop for the
    // dialer's reconnect instead of holding it for a keepalive timeout.
    resume: &ResumeNotifier,
) {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    let accept = InboundAccept {
        listener,
        identity,
        certified,
        storage,
        options,
        replace_holdoff: REPLACE_HOLDOFF,
    };
    // Boxed so `run`'s future, which holds this one, stays small.
    Box::pin(hold_inbound_sessions(
        &accept, fanout, registry, metrics, resume,
    ))
    .await;
}

/// [`listener_loop`]'s body, once there is a listener: one session at a
/// time, each raced against its own peer's replacement. Separate so a test
/// can drive it with its own holdoff.
async fn hold_inbound_sessions(
    accept: &InboundAccept<'_>,
    fanout: &SessionFanout,
    registry: &SessionRegistry,
    metrics: &Arc<Metrics>,
    resume: &ResumeNotifier,
) {
    let storage = accept.storage;
    let keepalive = KeepaliveConfig::default();
    // A session that has already authenticated and is waiting its turn: set
    // only when the held session's own peer reconnected and replaced it.
    let mut adopted: Option<EstablishedSession> = None;
    loop {
        let session = match adopted.take() {
            Some(session) => session,
            None => match accept.authenticated().await {
                Some(session) => session,
                None => continue,
            },
        };
        let info = session.info().clone();
        println!(
            "Session established with \"{}\" (inbound).",
            info.peer_device_name
        );
        touch_last_connected(&**storage, info.peer_fingerprint);
        metrics.record_session_established(true);
        let established_at = Instant::now();

        let (events_tx, mut events_rx) = mpsc::channel(64);
        let (outbound_tx, mut outbound_rx) = outbound_channel();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        // Kept for a replacement: it ends this session exactly the way a
        // revocation or a violation does, so teardown is the ordinary one.
        let replace_kill = shutdown_tx.clone();
        let session_id = info.session_id;
        registry_lock(registry).insert(
            session_id,
            SessionRoute {
                sink: FrameSink::Inbound(outbound_tx),
                kill: Some(shutdown_tx),
                peer_fingerprint: info.peer_fingerprint,
                features: info.features,
                established_at,
            },
        );
        fanout.established(&info).await;

        let frame_sink = fanout.clone();
        let drain = tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                if let SessionEvent::Frame(frame) = event {
                    frame_sink.frame(session_id, frame).await;
                }
            }
        });
        // Taken per session, after the accept: a resume that came
        // before this session existed is not this session's.
        let mut resumed = resume.watch();
        // A second view of the same transitions, asked once the session is
        // over: did the machine start going to sleep meanwhile?
        let mut power = resume.watch();
        let (reason, replacement) = {
            // Boxed: both live across the select, and inline they would make
            // this loop's own future needlessly large.
            let mut run = Box::pin(run_session(
                session,
                &events_tx,
                &mut outbound_rx,
                &mut shutdown_rx,
                &mut resumed,
                &keepalive,
            ));
            let mut replacement =
                Box::pin(accept.replacement_for(info.peer_fingerprint, established_at));
            tokio::select! {
                // A session that has already ended is reported for what
                // ended it, not as replaced.
                biased;
                reason = &mut run => (reason, None),
                arriving = &mut replacement => {
                    tracing::info!(
                        session_id = %session_id,
                        replacement = %arriving.info().session_id,
                        peer_id = %info.peer_fingerprint,
                        "the peer reconnected; replacing its previous session"
                    );
                    if !end_replaced_session(
                        run.as_mut(),
                        &replace_kill,
                        REPLACE_TEARDOWN_BUDGET,
                    )
                    .await
                    {
                        // Stuck writing to the dead socket: dropped below,
                        // which closes it. The release path still runs.
                        tracing::warn!(
                            session_id = %session_id,
                            "replaced session did not stop within its budget; dropping it"
                        );
                    }
                    (DisconnectReason::Replaced, Some(arriving))
                }
            }
        };
        metrics.record_session_ended(&reason, established_at.elapsed());
        // The whole ordinary teardown — route retired, control ended, held
        // input released — completes before the replacement is announced.
        finish_session(outbound_rx, registry, session_id, events_tx, drain, fanout).await;
        println!(
            "Session with \"{}\" ended: {reason}.",
            info.peer_device_name
        );
        adopted = replacement;
        if power.suspend_pending() {
            hold_while_suspending(adopted.take(), power).await;
        }
    }
}

/// The listener's half of ending the session at suspend (feature/193): once
/// the machine has announced it is going to sleep, accept nothing — not even
/// a replacement already adopted — until it resumes.
///
/// The peer is awake and redials within a second of seeing the close. Were
/// that connection accepted before the process froze, the new session's own
/// resume watch would have been taken after the suspend, so it would never
/// learn of it, and the machine would sleep holding it: the peer back to a
/// 15 s keepalive silence, the very thing ending the session avoided.
/// Connections that arrive meanwhile wait in the kernel's accept queue, and
/// one still within its dialer's establishment timeout is accepted on the
/// resume. A replacement adopted during the release flush is closed instead
/// (within what is left of the suspend budget), which the dialer reads as an
/// ordinary close.
///
/// Bounded by `SUSPEND_REDIAL_FALLBACK`, as the dialer is, in case the
/// suspend was vetoed and no resume follows.
async fn hold_while_suspending(
    adopted: Option<EstablishedSession>,
    mut power: crossover_core::ResumeWatch,
) {
    use crossover_core::supervision::{
        SUSPEND_BUDGET, SUSPEND_REDIAL_FALLBACK, SUSPEND_RELEASE_FLUSH,
    };
    if let Some(session) = adopted {
        let close_budget = SUSPEND_BUDGET.saturating_sub(SUSPEND_RELEASE_FLUSH);
        let _ = tokio::time::timeout(close_budget, session.close()).await;
    }
    tracing::info!("system suspending; holding inbound connections until it resumes");
    if !power.until_resumed(SUSPEND_REDIAL_FALLBACK).await {
        tracing::info!("no resume followed the suspend; accepting connections again");
    }
}

/// How long an inbound session must have been held before a reconnect from
/// its own peer may replace it.
///
/// The rate limit on replacement. A reconnect is not refused inside the
/// window, only left in the kernel's accept queue until the window closes,
/// well inside the dialer's establishment timeout. It never delays the case
/// replacement exists for: a session left half-open by a sleep or a pulled
/// cable has been held far longer than this. What it bounds is a peer
/// dialing in a tight loop, a buggy build, or two processes running as the
/// one identity: they cannot churn this machine's teardown, with its
/// release-all and clipboard reset, faster than once per window. The
/// dialer's own backoff then slows them further, because a replaced session
/// dies young and young sessions do not reset it.
const REPLACE_HOLDOFF: Duration = Duration::from_secs(5);

/// What an authenticated connection that arrives while a session is held
/// means for that session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhileHeld {
    /// The same pinned identity as the held session: its peer has come back
    /// on a new connection, so the held one is presumed dead and replaced.
    Replace,
    /// Any other identity. Turned away, and the held session is untouched:
    /// a peer can end its own session and nobody else's.
    TurnAway,
}

/// Judge a connection that authenticated as `arriving` while a session with
/// `held` is live. Only the TLS-authenticated SPKI fingerprint counts: the
/// device id and name in `Hello` are self-reported, so matching on them
/// would let one trusted peer end another's session by claiming its id.
fn judge_while_held(held: SpkiFingerprint, arriving: SpkiFingerprint) -> WhileHeld {
    if arriving == held {
        WhileHeld::Replace
    } else {
        WhileHeld::TurnAway
    }
}

/// How much longer a session held for `held_for` waits before a replacement
/// may be accepted, given a `holdoff` of [`REPLACE_HOLDOFF`].
fn replacement_wait(holdoff: Duration, held_for: Duration) -> Duration {
    holdoff.saturating_sub(held_for)
}

/// How long turning away a different peer's connection may spend on a
/// polite close before the socket is simply dropped.
const TURN_AWAY_CLOSE_BUDGET: Duration = Duration::from_secs(1);

/// Read the trust store on the blocking pool rather than on the calling
/// task.
///
/// The accept path calls this for every inbound connection, and beside a
/// held session that path is polled on the same task as the session loop.
/// A load is a file read plus, on Windows, a DPAPI unprotect: blocking
/// syscalls whose timing anyone on the LAN who can complete a TCP connect
/// would otherwise inject into the held session's input path. Not cached
/// by modification time: this read is what revocation rests on, and a
/// cache adds a staleness rule to get wrong for a cost the blocking pool
/// already removes. The TLS server config built from the result stays on
/// the task: pure CPU over a handful of pinned keys, one connection at a
/// time.
async fn load_trust_off_task(storage: &Arc<dyn SecureStorage>) -> Result<TrustStore, String> {
    let storage = Arc::clone(storage);
    match tokio::task::spawn_blocking(move || TrustStore::load(&*storage)).await {
        Ok(Ok(trust)) => Ok(trust),
        Ok(Err(error)) => Err(error.to_string()),
        Err(error) => Err(format!("trust store read did not complete: {error}")),
    }
}

/// How long a replaced session's loop gets to notice its kill switch before
/// it is dropped where it stands.
///
/// The loop sees the kill only between frames; if it is inside a write to
/// the half-open socket that write's own deadline could hold it for most of
/// the keepalive timeout. Dropping it closes the socket, and the ordinary
/// teardown — held input released — runs either way, so the old session
/// is gone, and the new one adopted, within this budget of the reconnect
/// authenticating.
const REPLACE_TEARDOWN_BUDGET: Duration = Duration::from_secs(2);

/// End a session being replaced: fire its kill switch and give its loop
/// `budget` to finish. `false` if it had to be abandoned instead; the
/// caller runs the full teardown in both cases.
async fn end_replaced_session<F>(
    run: std::pin::Pin<&mut F>,
    kill: &watch::Sender<bool>,
    budget: Duration,
) -> bool
where
    F: std::future::Future<Output = DisconnectReason>,
{
    let _ = kill.send(true);
    tokio::time::timeout(budget, run).await.is_ok()
}

/// The inbound role's way to get one authenticated session, shared by the
/// idle accept and the accept that runs beside a held session, so both
/// read trust the same way and are bounded the same way.
struct InboundAccept<'a> {
    listener: &'a SessionListener,
    identity: &'a DeviceIdentity,
    certified: &'a CertifiedIdentity,
    storage: &'a Arc<dyn SecureStorage>,
    options: &'a SessionOptions,
    /// [`REPLACE_HOLDOFF`], except under test.
    replace_holdoff: Duration,
}

impl InboundAccept<'_> {
    /// Accept one connection and establish it, or `None` after logging why
    /// not. One handshake at a time, bounded by the establishment timeout.
    ///
    /// Trust is read **after** the connection arrives and before its
    /// handshake: pairings and revocations made by other crossover
    /// invocations — including while this listener sat idle — apply to it.
    async fn authenticated(&self) -> Option<EstablishedSession> {
        let pending = match self.listener.accept_connection().await {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(error = %error, "inbound accept failed");
                tokio::time::sleep(Duration::from_millis(500)).await;
                return None;
            }
        };
        let trust = match load_trust_off_task(self.storage).await {
            Ok(trust) => trust,
            Err(error) => {
                // Fail closed: the connection is dropped unjudged.
                tracing::error!(error = %error, "trust store unreadable; retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
                return None;
            }
        };
        let local = LocalNode {
            identity: self.identity,
            certified: self.certified,
            trust: &trust,
        };
        let session = match pending.establish(&local, self.options).await {
            Ok(session) => session,
            Err(error) => {
                tracing::warn!(error = %error, "inbound session failed");
                // Avoid a hot loop if the failure is instantaneous.
                tokio::time::sleep(Duration::from_millis(500)).await;
                return None;
            }
        };
        // Judged again at the moment of adoption. The handshake can take up
        // to the establishment timeout, and a peer revoked inside it would
        // otherwise get a fresh session — and, beside a held one, end it —
        // until the next revocation poll noticed.
        let fingerprint = session.info().peer_fingerprint;
        let still_trusted = load_trust_off_task(self.storage)
            .await
            .is_ok_and(|trust| trust.find_by_fingerprint(fingerprint).is_some());
        if !still_trusted {
            tracing::warn!(
                session_id = %session.info().session_id,
                peer_id = %fingerprint,
                "peer revoked (or trust store unreadable) during its handshake; not adopted"
            );
            let _ = tokio::time::timeout(TURN_AWAY_CLOSE_BUDGET, session.close()).await;
            return None;
        }
        Some(session)
    }

    /// Keep accepting while a session with `held` is live, and resolve with
    /// the first connection that authenticates as that same peer.
    ///
    /// Every connection goes through [`Self::authenticated`] — the same
    /// trust read, the same mutual TLS, the same timeout, one at a time —
    /// so nothing short of a fully established session from the held
    /// session's own pinned identity resolves this. A failed handshake, an
    /// unknown or revoked identity, or a different trusted peer leaves the
    /// held session exactly as it was. Waits out [`REPLACE_HOLDOFF`] first.
    ///
    /// Dropped, not finished, when the held session ends on its own: a
    /// handshake in flight then is abandoned, and its dialer retries.
    async fn replacement_for(
        &self,
        held: SpkiFingerprint,
        established_at: Instant,
    ) -> EstablishedSession {
        tokio::time::sleep(replacement_wait(
            self.replace_holdoff,
            established_at.elapsed(),
        ))
        .await;
        loop {
            let Some(arriving) = self.authenticated().await else {
                continue;
            };
            let info = arriving.info();
            match judge_while_held(held, info.peer_fingerprint) {
                WhileHeld::Replace => return arriving,
                WhileHeld::TurnAway => {
                    tracing::warn!(
                        session_id = %info.session_id,
                        peer_id = %info.peer_fingerprint,
                        peer_name = %info.peer_device_name,
                        "another trusted peer connected while a session is held; turned away"
                    );
                    let _ = tokio::time::timeout(TURN_AWAY_CLOSE_BUDGET, arriving.close()).await;
                }
            }
        }
    }
}

/// Narrate the outbound supervisor events; pends forever when there is no
/// outbound role.
async fn outbound_event_loop(
    events: Option<mpsc::Receiver<SessionEvent>>,
    handle: Option<Arc<crossover_core::supervision::SupervisorHandle>>,
    storage: &Arc<dyn SecureStorage>,
    fanout: &SessionFanout,
    registry: &SessionRegistry,
    metrics: &Arc<Metrics>,
) {
    let Some(mut events) = events else {
        return std::future::pending().await;
    };
    // The supervisor runs one session at a time, so every Frame between an
    // Established and its Disconnected belongs to this id — which the
    // control driver needs to scope the grant to the right session.
    let mut current_session: Option<uuid::Uuid> = None;
    // When the live session was established, for its connected duration.
    let mut established_at: Option<Instant> = None;
    // When the link dropped, to measure how long recovery took (§4).
    let mut down_since: Option<Instant> = None;
    while let Some(event) = events.recv().await {
        match event {
            SessionEvent::Established(info) => {
                println!(
                    "Session established with \"{}\" (outbound).",
                    info.peer_device_name
                );
                touch_last_connected(&**storage, info.peer_fingerprint);
                metrics.record_session_established(false);
                if let Some(down) = down_since.take() {
                    metrics.record_reconnect_recovery(down.elapsed());
                }
                established_at = Some(Instant::now());
                current_session = Some(info.session_id);
                // Register the outbound session so control frames route to
                // it by id. No kill switch: the supervisor has no
                // per-session termination (an accepted limitation).
                if let Some(handle) = &handle {
                    registry_lock(registry).insert(
                        info.session_id,
                        SessionRoute {
                            sink: FrameSink::Outbound(Arc::clone(handle)),
                            kill: None,
                            peer_fingerprint: info.peer_fingerprint,
                            features: info.features,
                            // Set just above, when the session came up.
                            established_at: established_at.unwrap_or_else(Instant::now),
                        },
                    );
                }
                fanout.established(&info).await;
            }
            SessionEvent::Disconnected {
                session_id,
                reason,
                retry_in,
            } => {
                if let Some(since) = established_at.take() {
                    metrics.record_session_ended(&reason, since.elapsed());
                }
                match retry_in {
                    Some(delay) => {
                        // Will retry: start the recovery clock.
                        down_since = Some(Instant::now());
                        println!(
                            "Outbound session ended ({reason}); retrying in {}s.",
                            delay.as_secs_f32()
                        );
                    }
                    None => println!("Outbound session ended ({reason})."),
                }
                current_session = None;
                registry_lock(registry).remove(&session_id);
                fanout.lost(session_id).await;
            }
            SessionEvent::ConnectFailed { error, retry_in } => {
                // A failed establish that will be retried — the app-level
                // stand-in for "retransmitted" (TCP hides its own).
                metrics.record_reconnect_attempt();
                println!(
                    "Connect failed ({error}); retrying in {}s.",
                    retry_in.as_secs_f32()
                );
            }
            SessionEvent::Frame(frame) => {
                if let Some(session) = current_session {
                    fanout.frame(session, frame).await;
                }
            }
        }
        // A Disconnected event also voids sync state.
    }
}

/// Best-effort bookkeeping: record a successful connection in the trust
/// store. Failure is logged, never fatal - bookkeeping must not kill a
/// healthy session.
fn touch_last_connected(storage: &dyn SecureStorage, fingerprint: SpkiFingerprint) {
    let result = TrustStore::load(storage).and_then(|mut store| {
        if store.record_connection(fingerprint) {
            store.save(storage)?;
        }
        Ok(())
    });
    if let Err(error) = result {
        tracing::warn!(error = %error, "could not record last-connected time");
    }
}

fn local_pairing_identity(identity: &DeviceIdentity) -> anyhow::Result<PairingIdentity> {
    Ok(PairingIdentity {
        device_id: identity.device_id(),
        device_name: identity.device_name().to_owned(),
        fingerprint: identity.spki_fingerprint()?,
    })
}

fn persist_paired_peer(
    storage: &dyn crossover_platform::SecureStorage,
    peer: &PairedPeer,
    dialed_address: Option<&str>,
) -> anyhow::Result<()> {
    let mut store = TrustStore::load(storage).context("loading trust store")?;
    let mut record = TrustedPeer::new(peer.device_id, &peer.device_name, peer.fingerprint)
        .context("building trust record")?;
    if let Some(address) = dialed_address {
        record.add_remembered_address(address)?;
    }
    let replaced = store.add_peer(record).context("recording trusted peer")?;
    store.save(storage).context("persisting trust store")?;
    if replaced {
        println!("(Refreshed an existing pairing with the same identity key.)");
    }
    Ok(())
}

fn print_paired(peer: &PairedPeer) {
    println!();
    println!("Paired with \"{}\" ({}).", peer.device_name, peer.device_id);
    println!("  pinned fingerprint: {}", peer.fingerprint);
}

/// Compact age for human output; structured logs carry exact values.
fn age(unix: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let elapsed = now.saturating_sub(unix);
    if elapsed < 60 {
        "just now".to_owned()
    } else if elapsed < 3600 {
        format!("{}m ago", elapsed / 60)
    } else if elapsed < 86_400 {
        format!("{}h ago", elapsed / 3600)
    } else {
        format!("{}d ago", elapsed / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::watch;
    use uuid::Uuid;

    use crossover_core::outbound::{CommandSender, command_lanes};
    use crossover_core::{
        FrameTarget, MAX_BACKGROUND_QUEUE_FRAMES, SendPriority, SessionCommand, outbound_channel,
    };
    use crossover_protocol::hello::MessageType;
    use crossover_security::{CertifiedIdentity, DeviceIdentity, TrustStore, TrustedPeer};

    use super::{SessionRegistry, TopologyEvent, age, registry_lock, revoked_session_ids};

    /// The end of the Windows session (feature/187) ends control through the
    /// ordinary release path — the one that sends the peer `ReleaseAllInput`
    /// — before the run is let go, and it waits for nothing but that.
    #[tokio::test(start_paused = true)]
    async fn the_session_end_releases_control_before_the_run_ends() {
        let session_ending = tokio::sync::Notify::new();
        let (events, mut received) = tokio::sync::mpsc::channel(4);

        // Fired before anyone waits: the permit is kept, as when Windows
        // ends the session during startup.
        session_ending.notify_one();
        super::release_on_session_end(&session_ending, &events).await;

        assert!(matches!(
            received.try_recv(),
            Ok(crossover_core::InputControlEvent::ReleaseControl)
        ));
        assert!(received.try_recv().is_err(), "exactly one release");
    }

    /// Every suspend (feature/193) ends control through the ordinary release
    /// path, once per announcement, and a full control queue neither blocks
    /// the task nor stops it hearing the next suspend.
    #[tokio::test(start_paused = true)]
    async fn each_suspend_releases_control_once_without_waiting_on_the_queue() {
        let notifier = crossover_core::ResumeNotifier::new();
        let (events, mut received) = tokio::sync::mpsc::channel(1);
        let task = super::release_on_suspend(notifier.watch(), events.clone());
        tokio::pin!(task);
        let quiet = std::time::Duration::from_secs(1);

        notifier.notify_suspend();
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(
            received.try_recv(),
            Ok(crossover_core::InputControlEvent::ReleaseControl)
        ));
        assert!(received.try_recv().is_err(), "exactly one release");

        // A resume releases nothing.
        notifier.notify();
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(received.try_recv().is_err());

        // Queue full: the release is dropped, the task carries on.
        events
            .try_send(crossover_core::InputControlEvent::RequestControl)
            .unwrap();
        notifier.notify_suspend();
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        let _ = received.try_recv();
        notifier.notify_suspend();
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(
            received.try_recv(),
            Ok(crossover_core::InputControlEvent::ReleaseControl)
        ));

        // The task only runs again after the wake: the resume discards the
        // suspend it never acted on, and nothing is released at the user.
        notifier.notify_suspend();
        notifier.notify();
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(
            received.try_recv().is_err(),
            "a stale suspend released control"
        );
    }

    /// Each time the display turns off one `DisplayOff` reaches the control
    /// driver — never `ReleaseControl`, which would end this machine's own
    /// control of the peer first. A full queue delays it rather than losing
    /// it, and a display back on by then cancels it.
    #[tokio::test(start_paused = true)]
    async fn each_display_off_ends_a_peers_control_once() {
        use crossover_core::InputControlEvent::{DisplayOff, RequestControl};
        use crossover_platform::DisplayPower::{Off, On};

        let notifier = crossover_core::DisplayNotifier::new();
        let (events, mut received) = tokio::sync::mpsc::channel(1);
        let task = super::release_on_display_off(notifier.watch(), events.clone());
        tokio::pin!(task);
        let quiet = std::time::Duration::from_secs(1);

        // The first state reported, with no announcement before it, counts.
        notifier.notify(Off);
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(received.try_recv(), Ok(DisplayOff)));
        assert!(received.try_recv().is_err(), "exactly one release");

        // Queue full: delayed until there is room.
        events.try_send(RequestControl).unwrap();
        notifier.notify(On);
        notifier.notify(Off);
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(received.try_recv(), Ok(RequestControl)));
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(received.try_recv(), Ok(DisplayOff)));

        // Queue full, and off-on-off before there is room: one release.
        events.try_send(RequestControl).unwrap();
        notifier.notify(On);
        notifier.notify(Off);
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        notifier.notify(On);
        notifier.notify(Off);
        assert!(matches!(received.try_recv(), Ok(RequestControl)));
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(matches!(received.try_recv(), Ok(DisplayOff)));
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(received.try_recv().is_err(), "released twice for one off");

        // Queue full, and the display back on before there is room.
        events.try_send(RequestControl).unwrap();
        notifier.notify(On);
        notifier.notify(Off);
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        notifier.notify(On);
        assert!(matches!(received.try_recv(), Ok(RequestControl)));
        assert!(tokio::time::timeout(quiet, &mut task).await.is_err());
        assert!(received.try_recv().is_err(), "a stale display-off released");
    }

    /// A full control queue cannot hold the session end up: the release is
    /// dropped (the peer releases on disconnect) and the run still ends.
    #[tokio::test(start_paused = true)]
    async fn a_full_control_queue_does_not_hold_up_the_session_end() {
        let session_ending = tokio::sync::Notify::new();
        let (events, _received) = tokio::sync::mpsc::channel(1);
        events
            .try_send(crossover_core::InputControlEvent::RequestControl)
            .unwrap();

        session_ending.notify_one();
        super::release_on_session_end(&session_ending, &events).await;
    }

    /// A `--left` run must not start depending on what the platform can
    /// *name*. The side model picks its crossing edge by position and
    /// reports an unaddressed destination, so a screen the OS declines to
    /// name — a USB display adapter, say — and two screens reporting one
    /// device string are both ordinary hardware here, not refusals. The one
    /// thing that does turn seamless off is a display that will not
    /// enumerate at all, and even that is a log rather than a panic.
    #[test]
    fn the_implicit_path_needs_geometry_and_never_identity() {
        use crossover_platform::fakes::FakeDisplay;
        use crossover_platform::{DisplayInfo, MonitorInfo, MonitorRect, Screen};
        use crossover_topology::DeviceId;

        use super::{LayoutSource, build_seamless};
        use crossover_core::LinkSide;

        const LOCAL: DeviceId = DeviceId::from_bytes([0x11; 16]);
        let implicit = LayoutSource::Implicit(LinkSide::Left);
        let rect = |left: i32| MonitorRect {
            left,
            top: 0,
            width: 1920,
            height: 1080,
        };
        let display = Arc::new(FakeDisplay::new(Screen {
            width: 1920,
            height: 1080,
        }));
        let handle = Arc::clone(&display) as Arc<dyn DisplayInfo>;

        // Named, unnamed, and two screens claiming one device string: all
        // three are geometry the side model can cross on.
        let layouts = [
            vec![MonitorInfo {
                id: Some("NAMED".to_owned()),
                rect: rect(0),
            }],
            vec![MonitorInfo {
                id: None,
                rect: rect(0),
            }],
            vec![
                MonitorInfo {
                    id: Some("DUP".to_owned()),
                    rect: rect(0),
                },
                MonitorInfo {
                    id: Some("DUP".to_owned()),
                    rect: rect(1920),
                },
            ],
        ];
        for layout in layouts {
            display.set_monitor_layout(layout.clone());
            let seamless = build_seamless(Some(&implicit), LOCAL, &handle)
                .unwrap_or_else(|| panic!("identity decided whether seamless ran, for {layout:?}"));
            assert!(
                !seamless.map.is_inert(),
                "the side model found no crossing at all, for {layout:?}"
            );
            // Whatever the platform named, an implicit arrangement reports
            // nothing: no device, no monitor, revision 0.
            assert_eq!(seamless.map.revision(), 0);
            for span in seamless.map.spans() {
                assert_eq!(span.target().device, None);
                assert_eq!(span.target().monitor, None);
            }
        }

        // A display that will not enumerate at all is the one refusal.
        display.fail_with("no display");
        assert!(build_seamless(Some(&implicit), LOCAL, &handle).is_none());

        // And no layout at all stays off, as it always did.
        display.clear_failure();
        assert!(build_seamless(None, LOCAL, &handle).is_none());
    }

    /// A **drawn** layout drives crossings, which is what this branch
    /// turned on: `build_seamless` builds an identified source from it, the
    /// derived map names the peer's real screens, and it carries the
    /// layout's own revision onto every crossing.
    ///
    /// The test that used to stand here asserted the opposite — that an
    /// explicit layout was *not* driven and printed a "not yet" line. Its
    /// intent (an explicit layout must not be silently flattened back to a
    /// side) is preserved by asserting what the spans actually say.
    #[test]
    fn a_drawn_layout_drives_crossings() {
        use crossover_platform::fakes::FakeDisplay;
        use crossover_platform::{DisplayInfo, MonitorInfo, MonitorRect, Screen};
        use crossover_topology::{
            DeviceId, DevicePair, Layout, LayoutRect, MonitorId, PlacedMonitor,
        };

        use super::{LayoutSource, build_seamless};

        const LOCAL: DeviceId = DeviceId::from_bytes([0x11; 16]);
        const PEER: DeviceId = DeviceId::from_bytes([0x22; 16]);
        const REVISION: u64 = 9;

        let placed = |device: DeviceId, id: &str, x: i32| PlacedMonitor {
            device,
            id: MonitorId::new(id).unwrap(),
            rect: LayoutRect {
                x,
                y: 0,
                width: 1920,
                height: 1080,
            },
        };
        let pair = DevicePair::new(LOCAL, PEER).unwrap();
        let layout = Layout::new(
            REVISION,
            LOCAL,
            vec![placed(LOCAL, "MINE", 0), placed(PEER, "THEIRS", 1920)],
            &pair,
        )
        .unwrap();

        let display = Arc::new(FakeDisplay::new(Screen {
            width: 1920,
            height: 1080,
        }));
        display.set_monitor_layout(vec![MonitorInfo {
            id: Some("MINE".to_owned()),
            rect: MonitorRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
        }]);
        let handle = Arc::clone(&display) as Arc<dyn DisplayInfo>;

        let source = LayoutSource::Explicit(layout.clone());
        let seamless =
            build_seamless(Some(&source), LOCAL, &handle).expect("a drawn layout must drive");
        assert_eq!(seamless.map.revision(), REVISION);
        assert_eq!(seamless.map.span_count(), 1);
        let span = &seamless.map.spans()[0];
        assert_eq!(span.target().device, Some(PEER));
        assert_eq!(
            span.target().monitor.as_ref().map(MonitorId::as_str),
            Some("THEIRS")
        );
        // Receiver's terms: the span sits on this machine's `Right` edge
        // and the cursor arrives on the peer's `Left`.
        assert_eq!(span.edge(), crossover_core::Edge::Right);
        assert_eq!(span.target().edge, crossover_core::Edge::Left);

        // A screen this machine no longer has is not a refusal: the
        // arrangement stands, it simply gives no crossings, and the log
        // line says so rather than the run failing.
        display.set_monitor_layout(vec![MonitorInfo {
            id: Some("SOMETHING-ELSE".to_owned()),
            rect: MonitorRect {
                left: 0,
                top: 0,
                width: 1920,
                height: 1080,
            },
        }]);
        let seamless =
            build_seamless(Some(&source), LOCAL, &handle).expect("still a configured arrangement");
        assert!(seamless.map.is_inert());
    }

    /// The stale-device rule at this branch's stage (ADR 0018): a drawn
    /// layout that places no screen for *this* machine is the residue of a
    /// previous pairing, so seamless stays off rather than crossing by an
    /// arrangement that describes other desks. The full pair check needs
    /// the peer's identity and lands with layout sync.
    #[test]
    fn a_layout_naming_other_machines_turns_seamless_off() {
        use crossover_platform::fakes::FakeDisplay;
        use crossover_platform::{DisplayInfo, Screen};
        use crossover_topology::{
            DeviceId, DevicePair, Layout, LayoutRect, MonitorId, PlacedMonitor,
        };

        use super::{LayoutSource, build_seamless};

        const LOCAL: DeviceId = DeviceId::from_bytes([0x11; 16]);
        const STRANGER_A: DeviceId = DeviceId::from_bytes([0x33; 16]);
        const STRANGER_B: DeviceId = DeviceId::from_bytes([0x44; 16]);

        let placed = |device: DeviceId, id: &str, x: i32| PlacedMonitor {
            device,
            id: MonitorId::new(id).unwrap(),
            rect: LayoutRect {
                x,
                y: 0,
                width: 1920,
                height: 1080,
            },
        };
        // A perfectly valid layout — of two machines that are not this one.
        let pair = DevicePair::new(STRANGER_A, STRANGER_B).unwrap();
        let layout = Layout::new(
            3,
            STRANGER_A,
            vec![placed(STRANGER_A, "A", 0), placed(STRANGER_B, "B", 1920)],
            &pair,
        )
        .unwrap();

        let display = Arc::new(FakeDisplay::new(Screen {
            width: 1920,
            height: 1080,
        }));
        let handle = Arc::clone(&display) as Arc<dyn DisplayInfo>;
        assert!(
            build_seamless(Some(&LayoutSource::Explicit(layout)), LOCAL, &handle).is_none(),
            "a layout from a previous pairing must not drive crossings"
        );
    }

    #[test]
    fn revoked_sessions_are_those_whose_peer_left_the_trust_store() {
        // Two identities; only `kept` stays trusted.
        let mk = |name: &str| {
            let id = DeviceIdentity::generate(name).unwrap();
            let cert = CertifiedIdentity::from_identity(&id).unwrap();
            (
                id.device_id(),
                id.device_name().to_owned(),
                cert.fingerprint(),
            )
        };
        let (kept_id, kept_name, kept_fp) = mk("kept");
        let (_revoked_id, _revoked_name, revoked_fp) = mk("revoked");

        let mut trust = TrustStore::new();
        trust
            .add_peer(TrustedPeer::new(kept_id, &kept_name, kept_fp).unwrap())
            .unwrap();

        let kept_session = Uuid::from_bytes([0x11; 16]);
        let revoked_session = Uuid::from_bytes([0x22; 16]);
        let live = vec![(kept_session, kept_fp), (revoked_session, revoked_fp)];

        // Only the session whose fingerprint is no longer trusted is returned.
        assert_eq!(revoked_session_ids(&live, &trust), vec![revoked_session]);
        // With both trusted, nothing is revoked.
        trust
            .add_peer(
                TrustedPeer::new(Uuid::from_bytes([0x33; 16]), "revoked", revoked_fp).unwrap(),
            )
            .unwrap();
        assert!(revoked_session_ids(&live, &trust).is_empty());
    }

    /// A fail-closed termination is a security action, so it rides High
    /// even though it comes off the clipboard driver's otherwise-bulk
    /// stream (docs/PROTOCOL.md §7).
    #[test]
    fn terminations_ride_the_interactive_lane_and_bulk_frames_do_not() {
        use crossover_core::outbound::command_priority;
        use crossover_core::{FrameTarget, SendPriority, SessionCommand};
        use crossover_protocol::hello::MessageType;

        let target = FrameTarget::Broadcast;
        let frame = |message_type: MessageType| SessionCommand::SendFrame {
            target,
            message_type: message_type.wire(),
            payload: Vec::new(),
        };
        assert_eq!(
            command_priority(&SessionCommand::TerminateSession {
                target,
                reason: "invalid payload".to_owned(),
            }),
            SendPriority::High
        );
        assert_eq!(
            command_priority(&frame(MessageType::InputBatch)),
            SendPriority::High
        );
        assert_eq!(
            command_priority(&frame(MessageType::ClipboardData)),
            SendPriority::Background
        );
    }

    /// One live session whose writer never runs, plus a running mux: the rig
    /// the two wedged-path tests share.
    struct WedgeRig {
        session: Uuid,
        clipboard: CommandSender,
        control: CommandSender,
        outbound: crossover_core::OutboundReceiver,
        registry: SessionRegistry,
        killed: watch::Receiver<bool>,
    }

    fn wedge_rig() -> WedgeRig {
        use std::collections::HashMap;
        use std::sync::Mutex;
        use std::time::Instant;

        use super::{FrameSink, SessionRoute, merge_command_lanes, spawn_command_mux};

        let identity = DeviceIdentity::generate("wedged-peer").unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();
        let session = Uuid::from_bytes([0x55; 16]);

        let (sink, outbound) = outbound_channel();
        let (kill_tx, killed) = watch::channel(false);
        let registry: SessionRegistry = Arc::new(Mutex::new(HashMap::from([(
            session,
            SessionRoute {
                sink: FrameSink::Inbound(sink),
                kill: Some(kill_tx),
                peer_fingerprint: certified.fingerprint(),
                features: crossover_protocol::hello::FeatureFlags::NONE,
                established_at: Instant::now(),
            },
        )])));

        let (clipboard, clipboard_rx) = command_lanes();
        let (control, control_rx) = command_lanes();
        spawn_command_mux(
            Arc::clone(&registry),
            merge_command_lanes([clipboard_rx, control_rx]),
            None,
        );

        WedgeRig {
            session,
            clipboard,
            control,
            outbound,
            registry,
            killed,
        }
    }

    /// A producer parked on the wedged path, and how far it got.
    struct Wedged {
        producer: tokio::task::JoinHandle<()>,
        sent: Arc<std::sync::atomic::AtomicUsize>,
        at_wedge: usize,
    }

    impl Wedged {
        fn sent(&self) -> usize {
            self.sent.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    /// Wedge the whole Background path solid — the driver's own lane, the
    /// mux's, and the session's — and return once the producer is *provably*
    /// parked, with the number of commands it got in.
    ///
    /// Deterministic rather than timed: `#[tokio::test]` gives a
    /// current-thread runtime, so a sweep of `yield_now` runs every other
    /// task to its next await point. A producer that has not advanced across
    /// a whole sweep is parked on backpressure, not merely behind us.
    async fn wedge_background(sender: &CommandSender, session: Uuid) -> Wedged {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sent = Arc::new(AtomicUsize::new(0));
        let producer = {
            let sender = sender.clone();
            let sent = Arc::clone(&sent);
            tokio::spawn(async move {
                loop {
                    let bulk = SessionCommand::SendFrame {
                        target: FrameTarget::Session(session),
                        message_type: MessageType::ClipboardData.wire(),
                        payload: vec![0xBB; 128 * 1024],
                    };
                    if sender.send(bulk).await.is_err() {
                        return;
                    }
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            })
        };

        let mut previous = usize::MAX;
        loop {
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            let now = sent.load(Ordering::Relaxed);
            assert!(now < 4096, "the background path never saturated");
            if now == previous {
                assert!(!producer.is_finished(), "the producer stopped early");
                return Wedged {
                    producer,
                    sent,
                    at_wedge: now,
                };
            }
            previous = now;
        }
    }

    /// The hop the ADR 0013 drift-check singled out: the command mux
    /// *awaits* delivery into each session's queue, so a single task
    /// draining both classes would let one wedged Background path stall
    /// input for every session.
    #[tokio::test]
    async fn a_wedged_background_path_never_delays_a_high_frame_through_the_mux() {
        let mut rig = wedge_rig();
        let wedged = wedge_background(&rig.clipboard, rig.session).await.at_wedge;
        assert!(
            wedged >= MAX_BACKGROUND_QUEUE_FRAMES,
            "expected a full bulk backlog, got {wedged} commands"
        );

        // With bulk wedged solid, an input batch still crosses the mux…
        rig.control
            .send(SessionCommand::SendFrame {
                target: FrameTarget::Session(rig.session),
                message_type: MessageType::InputBatch.wire(),
                payload: b"pointer moved".to_vec(),
            })
            .await
            .unwrap();
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        // …and is the very next frame the writer would put on the wire.
        let frame = rig.outbound.recv().await.expect("a frame for the writer");
        assert_eq!(
            frame.message_type,
            MessageType::InputBatch.wire(),
            "input queued behind {wedged} bulk commands"
        );
        assert_eq!(frame.priority, SendPriority::High);
        assert_eq!(frame.payload, b"pointer moved");
    }

    /// The sharper case, and the one a per-*source* forwarder gets wrong:
    /// the High command comes from the **same driver** whose bulk wedged the
    /// path.
    ///
    /// A peer that stops reading its socket and then sends a malformed
    /// clipboard payload must still get its session killed. If the
    /// termination queues behind the bulk it just stalled, that peer has
    /// bought immunity from the fail-closed path (docs/PROTOCOL.md §7) by
    /// doing nothing more than refusing to read.
    #[tokio::test]
    async fn a_termination_overtakes_the_bulk_from_its_own_driver() {
        let mut rig = wedge_rig();
        let wedged = wedge_background(&rig.clipboard, rig.session).await.at_wedge;
        assert!(wedged >= MAX_BACKGROUND_QUEUE_FRAMES);
        assert!(
            !*rig.killed.borrow_and_update(),
            "the session died before the test began"
        );

        rig.clipboard
            .send(SessionCommand::TerminateSession {
                target: FrameTarget::Session(rig.session),
                reason: "malformed clipboard payload".to_owned(),
            })
            .await
            .expect("a wedged bulk lane blocked a fail-closed termination");
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        assert!(
            *rig.killed.borrow_and_update(),
            "the session was never killed: the termination is stuck behind \
             {wedged} bulk commands from the same driver"
        );
    }

    /// The teardown deadlock, in a test.
    ///
    /// Every step of session teardown after `run_session` returns —
    /// `drain.await`, `SessionFanout::lost` — pushes into the drivers'
    /// bounded event channels, and a driver parked on Background
    /// backpressure is not draining them. Dropping the session's receiver
    /// is the only thing that frees that path, so if it happens *after*
    /// those awaits the whole cycle closes: teardown waits on the driver,
    /// the driver waits on the send path, the send path waits on teardown.
    ///
    /// Structural: the producer's progress is the evidence. Retiring the
    /// route must unpark it; removing the registry entry alone must not be
    /// mistaken for having done so.
    /// A session only reports its duration when it closes, and shutdown
    /// cancels the loops that would have closed it. Without the sweep, the
    /// run that never lost its peer — the one whose uptime you actually
    /// want — reports zero connected time.
    #[test]
    fn sessions_still_live_at_shutdown_still_count_towards_connected_time() {
        use std::collections::HashMap;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        use crossover_core::metrics::Metrics;

        use super::{FrameSink, SessionRoute, close_live_sessions};

        let identity = DeviceIdentity::generate("still-up").unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();
        let (sink, _outbound) = outbound_channel();
        let registry: SessionRegistry = Arc::new(Mutex::new(HashMap::from([(
            Uuid::from_bytes([0x77; 16]),
            SessionRoute {
                sink: FrameSink::Inbound(sink),
                kill: None,
                peer_fingerprint: certified.fingerprint(),
                features: crossover_protocol::hello::FeatureFlags::NONE,
                established_at: Instant::now()
                    .checked_sub(Duration::from_secs(90))
                    .expect("90s before now is representable"),
            },
        )])));

        let metrics = Metrics::new();
        assert_eq!(metrics.snapshot().total_connected_ms, 0);

        close_live_sessions(&registry, &metrics);

        let report = metrics.snapshot();
        assert!(
            report.total_connected_ms >= 90_000,
            "a 90s live session contributed {}ms",
            report.total_connected_ms
        );
        assert_eq!(report.longest_session_ms, report.total_connected_ms);
    }

    /// A run that has just started has nothing worth recording, and
    /// `tokio::time::interval` fires immediately by default — so the first
    /// record has to be a full interval away, not at startup.
    #[tokio::test(start_paused = true)]
    async fn the_first_periodic_record_waits_a_full_interval() {
        use std::time::Duration;

        use super::{METRICS_LOG_INTERVAL, metrics_interval};

        let mut tick = metrics_interval();
        assert!(
            tokio::time::timeout(
                METRICS_LOG_INTERVAL
                    .checked_sub(Duration::from_secs(1))
                    .expect("the interval is longer than a second"),
                tick.tick(),
            )
            .await
            .is_err(),
            "the first record fired before a full interval had passed"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), tick.tick())
                .await
                .is_ok(),
            "the first record never arrived"
        );
    }

    #[tokio::test]
    async fn retiring_a_dead_session_unparks_everything_queued_behind_it() {
        use super::retire_session_route;

        let rig = wedge_rig();
        let wedged = wedge_background(&rig.clipboard, rig.session).await;
        assert!(wedged.at_wedge >= MAX_BACKGROUND_QUEUE_FRAMES);

        // Registry removal on its own changes nothing: the queues, not the
        // routing table, are what the producer is parked on.
        registry_lock(&rig.registry).remove(&rig.session);
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            wedged.sent(),
            wedged.at_wedge,
            "registry removal appeared to unpark the producer; the test is \
             no longer proving what it claims"
        );

        // Retiring the route drops the receiver, closes the byte budget,
        // and the whole chain drains.
        retire_session_route(rig.outbound, &rig.registry, rig.session);
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
        assert!(
            wedged.sent() > wedged.at_wedge,
            "the producer is still parked after the session was retired: \
             stuck at {} commands",
            wedged.at_wedge
        );
        wedged.producer.abort();
    }

    /// The deadlock guarded at the level that actually ships: the whole
    /// `finish_session` sequence, with a real mux, a real fanout, and a
    /// driver stand-in that parks exactly where the clipboard driver does —
    /// mid-send, and therefore not draining its own event channel.
    ///
    /// Testing `retire_session_route` alone was not enough: it left the one
    /// line a refactor is most likely to move — *where* teardown calls it —
    /// completely unguarded. Move it below `drain.await` and this hangs.
    #[tokio::test]
    async fn the_teardown_sequence_completes_against_a_parked_driver() {
        use crossover_core::supervision::SessionEvent;
        use crossover_protocol::RawFrame;

        use super::{SessionFanout, finish_session};

        let rig = wedge_rig();

        // Deliberately shallow, so the drain task reaches the block quickly.
        let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel(4);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(8);
        let fanout = SessionFanout {
            sync: sync_tx,
            control: control_tx,
            // Nothing in this test is about display topology; the hub's
            // queue exists so the fanout is whole, and is never read.
            topology: tokio::sync::mpsc::channel(4).0,
            metrics: None,
            // No peer is trusted in this rig, so the file-receive policy
            // it publishes is the closed one — which is all this test
            // needs from it, since it is about teardown, not files.
            storage: Arc::new(crossover_platform::fakes::InMemorySecureStorage::new()),
            registry: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            spool_open: false,
        };

        // The clipboard driver, in miniature: a serial loop that turns each
        // event into an outbound frame. Once the send path wedges it parks
        // mid-send and stops consuming events — the whole point.
        let clipboard_driver = {
            let sender = rig.clipboard.clone();
            let session = rig.session;
            tokio::spawn(async move {
                while sync_rx.recv().await.is_some() {
                    let bulk = SessionCommand::SendFrame {
                        target: FrameTarget::Session(session),
                        message_type: MessageType::ClipboardData.wire(),
                        payload: vec![0xBB; 4 * 1024 * 1024],
                    };
                    if sender.send(bulk).await.is_err() {
                        return;
                    }
                }
            })
        };
        // The control driver drains freely; it is not what parks.
        let control_driver =
            tokio::spawn(async move { while control_rx.recv().await.is_some() {} });

        // The session's own event drain, exactly as `listener_loop` spawns it.
        let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(64);
        let drain = {
            let fanout = fanout.clone();
            let session = rig.session;
            tokio::spawn(async move {
                while let Some(event) = events_rx.recv().await {
                    if let SessionEvent::Frame(frame) = event {
                        fanout.frame(session, frame).await;
                    }
                }
            })
        };

        // Fill the pipeline until it stops accepting: driver parked, event
        // channels full, drain task blocked pushing into them.
        while events_tx
            .try_send(SessionEvent::Frame(RawFrame {
                message_type: MessageType::ClipboardData.wire(),
                message_id: 1,
                payload: b"inbound".to_vec(),
            }))
            .is_ok()
        {}
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
        assert!(
            !clipboard_driver.is_finished() && !drain.is_finished(),
            "nothing parked; this test is not exercising the deadlock"
        );

        // The session dies. Teardown must complete.
        let teardown = {
            let fanout = fanout.clone();
            let registry = Arc::clone(&rig.registry);
            let session = rig.session;
            tokio::spawn(async move {
                finish_session(rig.outbound, &registry, session, events_tx, drain, &fanout).await;
            })
        };
        for _ in 0..1024 {
            tokio::task::yield_now().await;
        }
        assert!(
            teardown.is_finished(),
            "session teardown deadlocked against a parked driver: the send \
             path is retired too late to unpark it"
        );
        clipboard_driver.abort();
        control_driver.abort();
    }

    /// A session ending must release held input even while the clipboard
    /// driver is backed up, so the release path cannot be sequenced behind
    /// the clipboard one. A stuck key after disconnect is release-blocking
    /// (CLAUDE.md).
    #[tokio::test]
    async fn session_loss_reaches_the_control_driver_past_a_full_clipboard_queue() {
        use super::SessionFanout;
        use crossover_core::{InputControlEvent, SyncEvent};

        let (sync_tx, _sync_rx) = tokio::sync::mpsc::channel(4);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(4);
        let fanout = SessionFanout {
            sync: sync_tx,
            control: control_tx,
            // Nothing in this test is about display topology; the hub's
            // queue exists so the fanout is whole, and is never read.
            topology: tokio::sync::mpsc::channel(4).0,
            metrics: None,
            // No peer is trusted in this rig, so the file-receive policy
            // it publishes is the closed one — which is all this test
            // needs from it, since it is about teardown, not files.
            storage: Arc::new(crossover_platform::fakes::InMemorySecureStorage::new()),
            registry: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            spool_open: false,
        };

        // Back the clipboard driver's channel right up; nothing drains it.
        while fanout.sync.try_send(SyncEvent::LocalChanged).is_ok() {}

        let session = Uuid::from_bytes([0x77; 16]);
        let lost = {
            let fanout = fanout.clone();
            tokio::spawn(async move { fanout.lost(session).await })
        };
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        let event = control_rx
            .try_recv()
            .expect("session loss never reached the control driver");
        assert!(matches!(
            event,
            InputControlEvent::SessionLost { session: id } if id == session
        ));
        // And it got there without the clipboard send having completed —
        // proving the two are concurrent, not sequenced.
        assert!(
            !lost.is_finished(),
            "the clipboard channel drained; this test no longer proves the \
             release path is independent of it"
        );
        lost.abort();
    }

    /// The clipboard grants must reach the driver *before*
    /// `SessionEstablished` does. Establishment makes the driver re-read and
    /// re-announce the clipboard, and that read is judged against the
    /// grants: announced first, a paired peer's reconnect would meet the
    /// engine's closed default and its re-announcement would be refused —
    /// on every reconnect, and silently.
    #[tokio::test]
    async fn a_new_session_publishes_clipboard_grants_before_announcing_itself() {
        use std::collections::HashMap;
        use std::sync::Mutex;
        use std::time::Instant;

        use crossover_core::{
            ClipboardGrant, InputControlEvent, InputGrant, SessionInfo, SyncEvent,
        };
        use crossover_platform::fakes::InMemorySecureStorage;
        use crossover_protocol::hello::{FeatureFlags, OsFamily};
        use crossover_security::{SpkiFingerprint, TrustStore, TrustedPeer};

        use super::{FrameSink, SessionFanout, SessionRoute};

        let peer = Uuid::from_bytes([1; 16]);
        let fingerprint = SpkiFingerprint::from([1; 32]);
        let storage = InMemorySecureStorage::new();
        let mut trust = TrustStore::default();
        trust
            .add_peer(TrustedPeer::new(peer, "paired", fingerprint).unwrap())
            .unwrap();
        trust.save(&storage).unwrap();

        // Registered before `established` runs, as the accept and dial
        // paths both do.
        let session = Uuid::from_bytes([0x66; 16]);
        let (sink, _outbound) = outbound_channel();
        let registry: SessionRegistry = Arc::new(Mutex::new(HashMap::from([(
            session,
            SessionRoute {
                sink: FrameSink::Inbound(sink),
                kill: None,
                peer_fingerprint: fingerprint,
                features: FeatureFlags::NONE,
                established_at: Instant::now(),
            },
        )])));
        let (sync, mut sync_rx) = tokio::sync::mpsc::channel(16);
        let (control, mut control_rx) = tokio::sync::mpsc::channel(16);
        let (topology, _topology_rx) = tokio::sync::mpsc::channel(16);
        let fanout = SessionFanout {
            sync,
            control,
            topology,
            metrics: None,
            storage: Arc::new(storage),
            registry,
            spool_open: false,
        };

        fanout
            .established(&SessionInfo {
                session_id: session,
                peer_fingerprint: fingerprint,
                peer_device_id: peer,
                peer_device_name: "paired".to_owned(),
                peer_os: OsFamily::Windows,
                protocol_version: crossover_protocol::PROTOCOL_VERSION,
                features: FeatureFlags::NONE,
            })
            .await;

        let mut order = Vec::new();
        while let Ok(event) = sync_rx.try_recv() {
            order.push(event);
        }
        let grants = order.iter().position(|event| {
            matches!(
                event,
                SyncEvent::ClipboardGrants {
                    send: ClipboardGrant::Allowed,
                    receive: ClipboardGrant::Allowed,
                }
            )
        });
        let formats = order
            .iter()
            .position(|event| matches!(event, SyncEvent::PeerImageFormats(_)));
        let established = order
            .iter()
            .position(|event| matches!(event, SyncEvent::SessionEstablished));
        assert!(
            matches!((grants, established), (Some(g), Some(e)) if g < e),
            "the grants must precede the session announcement: {order:?}"
        );
        // And what the peer can install, judged by the same re-read (ADR
        // 0016).
        assert!(
            matches!((formats, established), (Some(f), Some(e)) if f < e),
            "the peer's image formats must precede the session announcement: {order:?}"
        );

        // And on the control driver's channel, the session's input grant
        // precedes its announcement (ADR 0021) — what pairing grants, both
        // kinds, for this paired peer.
        let mut control_order = Vec::new();
        while let Ok(event) = control_rx.try_recv() {
            control_order.push(event);
        }
        let input = control_order.iter().position(|event| {
            matches!(
                event,
                InputControlEvent::InputGrant { session: s, grant } if *s == session && *grant == InputGrant::FULL
            )
        });
        let announced = control_order
            .iter()
            .position(|event| matches!(event, InputControlEvent::SessionEstablished { .. }));
        assert!(
            matches!((input, announced), (Some(g), Some(e)) if g < e),
            "the input grant must precede the session announcement: {control_order:?}"
        );
    }

    /// A stand-in fanout over shallow channels, for the inbound-routing
    /// tests. Nothing in them touches the trust store or the registry, so
    /// both are empty.
    fn routing_fanout(
        sync: tokio::sync::mpsc::Sender<crossover_core::SyncEvent>,
        control: tokio::sync::mpsc::Sender<crossover_core::InputControlEvent>,
        topology: tokio::sync::mpsc::Sender<super::TopologyEvent>,
    ) -> super::SessionFanout {
        super::SessionFanout {
            sync,
            control,
            topology,
            metrics: None,
            storage: Arc::new(crossover_platform::fakes::InMemorySecureStorage::new()),
            registry: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            spool_open: false,
        }
    }

    fn raw(message_type: MessageType, payload: Vec<u8>) -> crossover_protocol::RawFrame {
        crossover_protocol::RawFrame {
            message_type: message_type.wire(),
            message_id: 1,
            payload,
        }
    }

    /// Let the runtime settle: a bounded number of polls, so a test that
    /// depends on something *not* completing cannot pass by being slow.
    async fn settle() {
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
    }

    /// The inbound head-of-line block behind the 2026-08-19 incident: every
    /// frame used to be broadcast to *both* drivers and awaited on both, so
    /// an inbound `ControlRequest` waited on the clipboard driver's queue —
    /// which then discarded it. With a saturated bulk path that wait was
    /// 4.7 s on hardware. Routing by message type means a control frame
    /// never touches the bulk path at all.
    #[tokio::test]
    async fn an_inbound_control_frame_is_not_gated_on_a_saturated_clipboard_queue() {
        use crossover_core::{InputControlEvent, SyncEvent};

        let (sync_tx, _sync_rx) = tokio::sync::mpsc::channel(4);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(16);
        let (topology_tx, _topology_rx) = tokio::sync::mpsc::channel(4);
        let fanout = routing_fanout(sync_tx, control_tx, topology_tx);
        let session = Uuid::from_bytes([0x5A; 16]);

        // Back the clipboard driver's queue right up and park a bulk frame
        // against it: the state the incident's machine was in.
        while fanout.sync.try_send(SyncEvent::LocalChanged).is_ok() {}
        let bulk = {
            let fanout = fanout.clone();
            tokio::spawn(async move {
                fanout
                    .frame(session, raw(MessageType::ClipboardChunk, vec![0xBB; 64]))
                    .await;
            })
        };
        settle().await;
        assert!(
            !bulk.is_finished(),
            "the clipboard queue drained; this test no longer saturates the bulk path"
        );

        // The control request arrives next. It must be handed to the control
        // driver and the call must *return* — a fanout that waits on the bulk
        // queue here stalls every frame behind this one.
        let answered = {
            let fanout = fanout.clone();
            tokio::spawn(async move {
                fanout
                    .frame(session, raw(MessageType::ControlRequest, vec![0x01, 0x00]))
                    .await;
            })
        };
        settle().await;
        assert!(
            answered.is_finished(),
            "an inbound control frame waited on the saturated clipboard queue"
        );

        let event = control_rx
            .try_recv()
            .expect("the control request never reached the control driver");
        assert!(matches!(
            event,
            InputControlEvent::Frame { frame, .. }
                if frame.message_type == MessageType::ControlRequest.wire()
        ));
        // And the bulk frame was never copied to the control driver.
        assert!(
            control_rx.try_recv().is_err(),
            "a clipboard frame was delivered to the control driver"
        );
        bulk.abort();
    }

    /// Routing is total and by class: clipboard traffic reaches only the
    /// sync driver, input and control traffic only the control driver, and
    /// same-driver order is exactly the arrival order.
    #[tokio::test]
    async fn inbound_frames_route_to_one_driver_in_arrival_order() {
        use crossover_core::{InputControlEvent, SyncEvent};

        let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel(32);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(32);
        let (topology_tx, mut topology_rx) = tokio::sync::mpsc::channel(32);
        let fanout = routing_fanout(sync_tx, control_tx, topology_tx);
        let session = Uuid::from_bytes([0x5B; 16]);

        let bulk = [
            MessageType::ClipboardOffer,
            MessageType::ClipboardAccept,
            MessageType::ClipboardDecline,
            MessageType::ClipboardChunk,
            MessageType::ClipboardData,
            MessageType::ClipboardApplied,
        ];
        let interactive = [
            MessageType::InputBatch,
            MessageType::ReleaseAllInput,
            MessageType::ControlRequest,
            MessageType::ControlResponse,
            MessageType::ControlRelease,
        ];
        for message_type in bulk.into_iter().chain(interactive) {
            fanout.frame(session, raw(message_type, vec![0x00])).await;
        }

        for expected in bulk {
            let Some(SyncEvent::Frame(frame)) = sync_rx.try_recv().ok() else {
                panic!("{expected:?} did not reach the sync driver in order");
            };
            assert_eq!(frame.message_type, expected.wire());
        }
        assert!(sync_rx.try_recv().is_err(), "interactive traffic leaked");

        for expected in interactive {
            let Some(InputControlEvent::Frame { frame, .. }) = control_rx.try_recv().ok() else {
                panic!("{expected:?} did not reach the control driver in order");
            };
            assert_eq!(frame.message_type, expected.wire());
        }
        assert!(control_rx.try_recv().is_err(), "bulk traffic leaked");
        assert!(
            topology_rx.try_recv().is_err(),
            "driver traffic reached the topology hub"
        );
    }

    /// A message type this build does not know keeps its old behavior — both
    /// drivers see it (each ignores it) — rather than being silently dropped
    /// by a classification that only knows the types it was written for.
    #[tokio::test]
    async fn an_unknown_message_type_still_reaches_both_drivers() {
        use crossover_core::{InputControlEvent, SyncEvent};

        let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel(4);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(4);
        let (topology_tx, _topology_rx) = tokio::sync::mpsc::channel(4);
        let fanout = routing_fanout(sync_tx, control_tx, topology_tx);

        fanout
            .frame(
                Uuid::from_bytes([0x5C; 16]),
                crossover_protocol::RawFrame {
                    message_type: 0x7777,
                    message_id: 1,
                    payload: vec![0xEE],
                },
            )
            .await;

        assert!(matches!(
            sync_rx.try_recv(),
            Ok(SyncEvent::Frame(frame)) if frame.message_type == 0x7777
        ));
        assert!(matches!(
            control_rx.try_recv(),
            Ok(InputControlEvent::Frame { frame, .. }) if frame.message_type == 0x7777
        ));
    }

    /// Display topology has exactly one owner (ADR 0018): both message
    /// types reach the layout-sync hub and **neither** driver, malformed
    /// or not.
    ///
    /// Decoding moved with the routing. This used to decode here and throw
    /// the value away, because there was no engine to hand it to; there is
    /// one now, and it owns the decode — which is what lets a malformed
    /// frame terminate the session through the ordinary
    /// `SessionCommand::TerminateSession` path every other driver uses for
    /// its own payload violations, instead of reaching into the registry
    /// from the fanout. The hub's own tests
    /// (`crate::topology_sync`) cover both outcomes.
    #[tokio::test]
    async fn topology_frames_reach_the_layout_sync_hub_and_no_driver() {
        use crossover_protocol::layout::{LayoutSync, MonitorReport, MonitorTopology};
        use crossover_topology::{DeviceId, LayoutRect, MonitorId, PlacedMonitor};

        let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel(4);
        let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(4);
        let (topology_tx, mut topology_rx) = tokio::sync::mpsc::channel(8);
        let fanout = routing_fanout(sync_tx, control_tx, topology_tx);
        let session = Uuid::from_bytes([0x5D; 16]);

        let rect = LayoutRect {
            x: 0,
            y: 0,
            width: 100,
            height: 100,
        };
        let topology = MonitorTopology {
            monitors: vec![MonitorReport {
                id: MonitorId::new("A").unwrap(),
                rect,
                scale_percent: 100,
                label: None,
                physical_size: None,
            }],
        };
        let layout = LayoutSync {
            revision: 1,
            origin: DeviceId::from_bytes([0x11; 16]),
            monitors: vec![
                PlacedMonitor {
                    device: DeviceId::from_bytes([0x11; 16]),
                    id: MonitorId::new("A").unwrap(),
                    rect,
                },
                PlacedMonitor {
                    device: DeviceId::from_bytes([0x22; 16]),
                    id: MonitorId::new("B").unwrap(),
                    rect: LayoutRect { x: 100, ..rect },
                },
            ],
        };

        // Well-formed, and deliberately malformed: both are the hub's, so
        // the routing decision cannot depend on the payload.
        let deliveries = [
            (
                MessageType::MonitorTopology,
                topology.encode_payload().unwrap(),
            ),
            (MessageType::LayoutSync, layout.encode_payload().unwrap()),
            (MessageType::MonitorTopology, vec![0xFF; 8]),
            (MessageType::LayoutSync, vec![0xFF; 8]),
        ];
        for (message_type, payload) in &deliveries {
            fanout
                .frame(session, raw(*message_type, payload.clone()))
                .await;
        }

        for (message_type, payload) in &deliveries {
            let Some(TopologyEvent::Frame { session: id, frame }) = topology_rx.try_recv().ok()
            else {
                panic!("{message_type:?} did not reach the topology hub in order");
            };
            assert_eq!(id, session);
            assert_eq!(frame.message_type, message_type.wire());
            assert_eq!(&frame.payload, payload);
        }
        assert!(
            sync_rx.try_recv().is_err(),
            "a topology frame reached the sync driver"
        );
        assert!(
            control_rx.try_recv().is_err(),
            "a topology frame reached the control driver"
        );
    }

    /// The config poll, end to end (ADR 0018): a save lands in the file,
    /// the poll notices, and the layout goes **to the hub** — while the
    /// state file's own `layout` field is left strictly alone, because the
    /// hub owns it (see `apply_config_changes`'s docs for why that
    /// ownership is load-bearing rather than tidy).
    ///
    /// A paused clock for the 2 s poll, against a real file: the timing is
    /// what is being tested, the filesystem is not being simulated.
    #[tokio::test(start_paused = true)]
    async fn the_config_poll_offers_a_changed_layout_to_the_hub_and_writes_no_layout_itself() {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU32, Ordering};

        use crossover_platform::Screen;
        use crossover_platform::fakes::FakeDisplay;
        use crossover_topology::DeviceId;

        use super::{ConfigWatch, apply_config_changes};
        use crate::topology_state::{TopologyStateWriter, initial_state};
        use crate::topology_sync::TopologyEvent;

        static COUNTER: AtomicU32 = AtomicU32::new(0);
        const LOCAL: &str = "11111111-1111-1111-1111-111111111111";
        const PEER: &str = "22222222-2222-2222-2222-222222222222";

        let dir: PathBuf = std::env::temp_dir().join(format!(
            "crossover-config-poll-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("sandbox");
        let config = dir.join("config.toml");
        let display = FakeDisplay::new(Screen {
            width: 1920,
            height: 1080,
        });
        let writer = Arc::new(TopologyStateWriter::start(
            dir.join("topology.json"),
            initial_state(
                DeviceId::from_bytes([0x11; 16]),
                "a".to_owned(),
                &display,
                None,
            ),
        ));
        let (topology_tx, mut topology_rx) = tokio::sync::mpsc::channel(8);

        let poll = tokio::spawn(apply_config_changes(
            ConfigWatch {
                path: Some(config.clone()),
                initial_signature: None,
            },
            Some(Arc::clone(&writer)),
            Some(topology_tx),
        ));

        // The editor saves an arrangement.
        std::fs::write(
            &config,
            format!(
                "schema_version = 2\n\n[layout]\nrevision = 4\norigin = \"{LOCAL}\"\n\n\
                 [[layout.monitor]]\ndevice = \"{LOCAL}\"\nid = \"A\"\nx = 0\ny = 0\n\
                 width = 100\nheight = 100\n\n\
                 [[layout.monitor]]\ndevice = \"{PEER}\"\nid = \"B\"\nx = 100\ny = 0\n\
                 width = 100\nheight = 100\n"
            ),
        )
        .unwrap();

        // Two ticks' worth: one to notice, and slack for the mtime read.
        tokio::time::advance(super::CONFIG_POLL * 3).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        let offered = topology_rx
            .try_recv()
            .expect("the changed layout never reached the hub");
        let TopologyEvent::LocalLayoutEdited(layout) = offered else {
            panic!("the poll offered something other than a layout: {offered:?}");
        };
        assert_eq!(layout.revision(), 4);

        // One save, one offer: the poll re-reads on every tick while the
        // file is fresh, and `last_offered` is what keeps that from
        // becoming a queue of duplicates.
        tokio::time::advance(super::CONFIG_POLL * 3).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            topology_rx.try_recv().is_err(),
            "one save was offered to the hub more than once"
        );

        // And the state file's layout is untouched: reporting it is the
        // hub's job, and the hub in this test never ran.
        assert!(
            writer.snapshot().layout.is_none(),
            "the config poll wrote the layout into the state file"
        );
        // The heartbeat is still this task's, though.
        assert!(writer.snapshot().written_at > 0);

        poll.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ages_read_naturally() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(age(now), "just now");
        assert_eq!(age(now - 120), "2m ago");
        assert_eq!(age(now - 7200), "2h ago");
        assert_eq!(age(now - 200_000), "2d ago");
        // A future timestamp (clock skew) saturates instead of panicking.
        assert_eq!(age(now + 500), "just now");
    }

    /// The one gate on the filesystem-write surface that this binary owns
    /// (ADR 0015, SECURITY.md invariant 8). Every step of it fails closed,
    /// and the two refusals stay distinguishable.
    #[test]
    fn file_receive_is_granted_only_when_every_live_peer_holds_the_grant() {
        use crossover_platform::fakes::InMemorySecureStorage;
        use crossover_security::{TrustStore, TrustedPeer};

        use super::{FileReceive, file_receive_policy};

        fn fingerprint(fill: u8) -> crossover_security::SpkiFingerprint {
            crossover_security::SpkiFingerprint::from([fill; 32])
        }

        let storage = InMemorySecureStorage::new();
        let mut trust = TrustStore::default();
        let mut granted =
            TrustedPeer::new(Uuid::from_bytes([1; 16]), "granted", fingerprint(1)).unwrap();
        granted.set_file_receive(true);
        let ungranted =
            TrustedPeer::new(Uuid::from_bytes([2; 16]), "ungranted", fingerprint(2)).unwrap();
        trust.add_peer(granted).unwrap();
        trust.add_peer(ungranted).unwrap();
        trust.save(&storage).unwrap();

        // No spool: permanent, and distinct from "not permitted" — the
        // origin learns files will never travel here, not that a grant
        // would fix it.
        assert_eq!(
            file_receive_policy(false, &storage, &[fingerprint(1)]),
            FileReceive::Unsupported
        );
        // Nobody connected: nothing to grant to.
        assert_eq!(
            file_receive_policy(true, &storage, &[]),
            FileReceive::Denied
        );
        // The granted peer, alone.
        assert_eq!(
            file_receive_policy(true, &storage, &[fingerprint(1)]),
            FileReceive::Allowed
        );
        // Default-off: a trusted peer is not a permitted one.
        assert_eq!(
            file_receive_policy(true, &storage, &[fingerprint(2)]),
            FileReceive::Denied
        );
        // The case the rule exists for: clipboard sync cannot tell which
        // peer an offer came from, so one ungranted peer closes the door
        // for both rather than lending the other's permission.
        assert_eq!(
            file_receive_policy(true, &storage, &[fingerprint(1), fingerprint(2)]),
            FileReceive::Denied
        );
        // An unknown fingerprint is not a grant either.
        assert_eq!(
            file_receive_policy(true, &storage, &[fingerprint(9)]),
            FileReceive::Denied
        );
        // A store that will not load must never open the surface.
        assert_eq!(
            file_receive_policy(true, &InMemorySecureStorage::new(), &[fingerprint(1)]),
            FileReceive::Denied
        );
    }

    /// The sending half's mirror of the gate above (ADR 0015). Checked in
    /// the same order a user needs to be told apart: whether the peer can
    /// even decode a file offer at all (`NotNegotiated`, docs/PROTOCOL.md
    /// §3.1 — an un-negotiated content type is fatal to the peer's
    /// session, so this must fail closed before anything is built) before
    /// whether it is permitted to (`Denied`).
    #[test]
    fn file_send_is_granted_only_when_negotiated_and_every_live_peer_holds_send() {
        use crossover_platform::fakes::InMemorySecureStorage;
        use crossover_protocol::hello::FeatureFlags;
        use crossover_security::{TrustStore, TrustedPeer};

        use super::{FileSend, file_send_policy};

        fn fingerprint(fill: u8) -> crossover_security::SpkiFingerprint {
            crossover_security::SpkiFingerprint::from([fill; 32])
        }

        let storage = InMemorySecureStorage::new();
        let mut trust = TrustStore::default();
        let paired = TrustedPeer::new(Uuid::from_bytes([1; 16]), "paired", fingerprint(1)).unwrap();
        trust.add_peer(paired).unwrap();
        trust.save(&storage).unwrap();

        let negotiated = FeatureFlags::FILE_CLIPBOARD;
        let not_negotiated = FeatureFlags::NONE;

        // Nobody connected: nothing to send to.
        assert_eq!(file_send_policy(&storage, &[]), FileSend::Denied);

        // A negotiated, trusted peer: `clipboard_send` is on by default
        // (`PeerPermissions::FULL`, unlike `file_receive`).
        assert_eq!(
            file_send_policy(&storage, &[(fingerprint(1), negotiated)]),
            FileSend::Allowed
        );

        // The peer never advertised FILE_CLIPBOARD.
        assert_eq!(
            file_send_policy(&storage, &[(fingerprint(1), not_negotiated)]),
            FileSend::NotNegotiated
        );

        // An unpaired fingerprint holds no `clipboard_send` grant at all,
        // and it closes the door for the trusted peer beside it too — the
        // same session-agnostic rule `file_receive_policy` applies, since
        // clipboard sync cannot address one selection at one peer.
        assert_eq!(
            file_send_policy(&storage, &[(fingerprint(9), negotiated)]),
            FileSend::Denied
        );
        assert_eq!(
            file_send_policy(
                &storage,
                &[(fingerprint(1), negotiated), (fingerprint(9), negotiated)]
            ),
            FileSend::Denied
        );

        // A store that will not load must never open the surface.
        assert_eq!(
            file_send_policy(
                &InMemorySecureStorage::new(),
                &[(fingerprint(1), negotiated)]
            ),
            FileSend::Denied
        );

        // The transition `apply_trust_changes`'s poll relies on: the store
        // changes underneath a live, previously-Allowed session, and the
        // very next read answers `Denied` with no session teardown and no
        // reconnect needed to observe it.
        let revoked = TrustStore::default();
        revoked.save(&storage).unwrap();
        assert_eq!(
            file_send_policy(&storage, &[(fingerprint(1), negotiated)]),
            FileSend::Denied
        );
    }

    /// ADR 0021's grant, judged for one peer: what pairing grants is both
    /// kinds, each kind follows its own flag, and an unknown peer or an
    /// unreadable store grants nothing.
    #[test]
    fn the_input_grant_follows_this_peers_record_and_fails_closed() {
        use crossover_core::InputGrant;
        use crossover_platform::fakes::InMemorySecureStorage;
        use crossover_security::{SpkiFingerprint, TrustStore, TrustedPeer};

        use super::input_grant;

        let storage = InMemorySecureStorage::new();
        let id = Uuid::from_bytes([1; 16]);
        let fingerprint = SpkiFingerprint::from([1; 32]);
        let mut trust = TrustStore::default();
        trust
            .add_peer(TrustedPeer::new(id, "paired", fingerprint).unwrap())
            .unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(input_grant(&storage, fingerprint), InputGrant::FULL);

        trust.set_keyboard(id, false).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            input_grant(&storage, fingerprint),
            InputGrant {
                keyboard: false,
                mouse: true,
                ..InputGrant::default()
            }
        );

        // Each secure-desktop grant is published from its own flag, and
        // neither moves the other or the input kinds.
        trust.set_sign_in_screen(id, true).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            input_grant(&storage, fingerprint),
            InputGrant {
                keyboard: false,
                mouse: true,
                sign_in_screen: true,
                elevation_prompt: false,
            }
        );
        trust.set_sign_in_screen(id, false).unwrap();
        trust.set_elevation_prompt(id, true).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            input_grant(&storage, fingerprint),
            InputGrant {
                keyboard: false,
                mouse: true,
                sign_in_screen: false,
                elevation_prompt: true,
            }
        );

        assert_eq!(
            input_grant(&storage, SpkiFingerprint::from([9; 32])),
            InputGrant::default()
        );
        assert_eq!(
            input_grant(&InMemorySecureStorage::new(), fingerprint),
            InputGrant::default()
        );
    }

    /// ADR 0016's formats, combined across live peers: each session's
    /// install bits (which `FeatureFlags::negotiate` takes from the peer),
    /// shared by all of them, and nothing from a session without chunked
    /// transfer.
    #[test]
    fn peer_image_formats_are_what_every_live_peer_can_install() {
        use crossover_protocol::clipboard::ImageFormat;
        use crossover_protocol::hello::FeatureFlags;

        use super::peer_image_formats;

        let fp = |fill: u8| crossover_security::SpkiFingerprint::from([fill; 32]);
        let windows =
            FeatureFlags::ADVERTISED.with_image_formats([ImageFormat::Dib, ImageFormat::Png]);
        let mac = FeatureFlags::ADVERTISED.with_image_formats([ImageFormat::Png]);
        let no_chunks = FeatureFlags::NONE.with_image_formats([ImageFormat::Png]);

        assert_eq!(peer_image_formats(&[]), FeatureFlags::NONE);
        let one = peer_image_formats(&[(fp(1), windows)]);
        assert!(one.can_install_image(ImageFormat::Dib) && one.can_install_image(ImageFormat::Png));
        assert!(
            !one.contains(FeatureFlags::CHUNKED_CLIPBOARD),
            "only install bits are published"
        );

        let both = peer_image_formats(&[(fp(1), windows), (fp(2), mac)]);
        assert!(!both.can_install_image(ImageFormat::Dib));
        assert!(both.can_install_image(ImageFormat::Png));

        assert_eq!(
            peer_image_formats(&[(fp(3), no_chunks)]),
            FeatureFlags::NONE
        );
    }

    /// The text-and-image grants the engine is given (docs/SECURITY.md §4,
    /// T9): what pairing grants is both directions, each direction is read
    /// independently, and every uncertain answer — nobody connected, a peer
    /// the store does not know, a store that will not load — is closed.
    #[test]
    fn clipboard_grants_follow_the_store_per_direction_and_fail_closed() {
        use crossover_core::ClipboardGrant::{Allowed, Denied};
        use crossover_platform::fakes::InMemorySecureStorage;
        use crossover_security::{TrustStore, TrustedPeer};

        use super::clipboard_grants;

        fn fingerprint(fill: u8) -> crossover_security::SpkiFingerprint {
            crossover_security::SpkiFingerprint::from([fill; 32])
        }

        let storage = InMemorySecureStorage::new();
        let id = Uuid::from_bytes([1; 16]);
        let mut trust = TrustStore::default();
        trust
            .add_peer(TrustedPeer::new(id, "paired", fingerprint(1)).unwrap())
            .unwrap();
        trust.save(&storage).unwrap();

        // Nobody connected: nothing to grant.
        assert_eq!(clipboard_grants(&storage, &[]), (Denied, Denied));
        // What pairing grants: both directions.
        assert_eq!(
            clipboard_grants(&storage, &[fingerprint(1)]),
            (Allowed, Allowed)
        );

        // `deny-clipboard --incoming`: only the receive grant closes.
        trust.set_clipboard_receive(id, false).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            clipboard_grants(&storage, &[fingerprint(1)]),
            (Allowed, Denied)
        );

        // `deny-clipboard --outgoing` as well, then `allow-clipboard
        // --incoming`: the directions move independently.
        trust.set_clipboard_send(id, false).unwrap();
        trust.set_clipboard_receive(id, true).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            clipboard_grants(&storage, &[fingerprint(1)]),
            (Denied, Allowed)
        );

        // An unknown fingerprint closes the door for the known peer beside
        // it, as the file policies do: the engine cannot address one peer.
        trust.set_clipboard_send(id, true).unwrap();
        trust.save(&storage).unwrap();
        assert_eq!(
            clipboard_grants(&storage, &[fingerprint(1), fingerprint(9)]),
            (Denied, Denied)
        );

        // A store that will not load never opens a clipboard.
        assert_eq!(
            clipboard_grants(&InMemorySecureStorage::new(), &[fingerprint(1)]),
            (Denied, Denied)
        );
    }

    /// Only the held session's own pinned identity may replace it. The
    /// fingerprint is the whole test: a different one — however trusted —
    /// is turned away, which is what keeps one paired peer from ending
    /// another's session.
    #[test]
    fn only_the_held_peers_own_identity_replaces_its_session() {
        use crossover_security::SpkiFingerprint;

        use super::{WhileHeld, judge_while_held};

        let held = SpkiFingerprint::from([1; 32]);
        assert_eq!(judge_while_held(held, held), WhileHeld::Replace);
        assert_eq!(
            judge_while_held(held, SpkiFingerprint::from([2; 32])),
            WhileHeld::TurnAway
        );
    }

    /// The holdoff counts from establishment and never goes negative: a
    /// young session waits out the rest of it, an old one waits not at all.
    #[test]
    fn a_replacement_waits_out_only_the_rest_of_the_holdoff() {
        use std::time::Duration;

        use super::{REPLACE_HOLDOFF, replacement_wait};

        assert_eq!(
            replacement_wait(REPLACE_HOLDOFF, Duration::ZERO),
            REPLACE_HOLDOFF
        );
        assert_eq!(
            replacement_wait(REPLACE_HOLDOFF, Duration::from_secs(2)),
            Duration::from_secs(3)
        );
        assert_eq!(
            replacement_wait(REPLACE_HOLDOFF, Duration::from_mins(10)),
            Duration::ZERO
        );
    }

    /// One machine on the loopback interface, set up the way `run` sets up
    /// the listening side, with the control driver's queue held by the test
    /// so it can see every session announced and every session lost — the
    /// loss being what releases held input (FR-4.4).
    struct ListeningRig {
        addr: std::net::SocketAddr,
        control: tokio::sync::mpsc::Receiver<crossover_core::InputControlEvent>,
        registry: SessionRegistry,
        /// A's own trust store, so a test can revoke a peer mid-run.
        storage: Arc<dyn crossover_platform::SecureStorage>,
        task: tokio::task::JoinHandle<()>,
    }

    /// A device for the loopback tests: its identity and the trust store it
    /// dials with.
    struct Device {
        identity: crossover_security::DeviceIdentity,
        certified: crossover_security::CertifiedIdentity,
        trust: crossover_security::TrustStore,
    }

    impl Device {
        fn new(name: &str) -> Self {
            let identity = crossover_security::DeviceIdentity::generate(name).unwrap();
            let certified =
                crossover_security::CertifiedIdentity::from_identity(&identity).unwrap();
            Self {
                identity,
                certified,
                trust: crossover_security::TrustStore::default(),
            }
        }

        fn record(&self) -> crossover_security::TrustedPeer {
            crossover_security::TrustedPeer::new(
                self.identity.device_id(),
                self.identity.device_name(),
                self.certified.fingerprint(),
            )
            .unwrap()
        }

        async fn dial(
            &self,
            addr: std::net::SocketAddr,
        ) -> Result<crossover_core::EstablishedSession, crossover_core::SessionError> {
            let local = crossover_core::LocalNode {
                identity: &self.identity,
                certified: &self.certified,
                trust: &self.trust,
            };
            crossover_core::connect(addr, &local, &loopback_options()).await
        }
    }

    fn loopback_options() -> crossover_core::SessionOptions {
        crossover_core::SessionOptions {
            establish_timeout: std::time::Duration::from_secs(5),
            ..crossover_core::SessionOptions::default()
        }
    }

    /// Start machine A's inbound role as `listener_loop` runs it, trusting
    /// exactly `trusted`, with no holdoff so a replacement is visible
    /// without sleeping.
    async fn listening_rig(a: Device, trusted: &[&Device]) -> ListeningRig {
        listening_rig_powered(a, trusted, crossover_core::ResumeNotifier::new()).await
    }

    /// [`listening_rig`], with the test holding the power notifications.
    async fn listening_rig_powered(
        a: Device,
        trusted: &[&Device],
        resume: crossover_core::ResumeNotifier,
    ) -> ListeningRig {
        use crossover_platform::fakes::InMemorySecureStorage;

        use super::{InboundAccept, SessionFanout, hold_inbound_sessions};

        let storage = InMemorySecureStorage::new();
        let mut store = crossover_security::TrustStore::default();
        for device in trusted {
            store.add_peer(device.record()).unwrap();
        }
        store.save(&storage).unwrap();
        let storage: Arc<dyn crossover_platform::SecureStorage> = Arc::new(storage);

        let listener = crossover_core::SessionListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let registry: SessionRegistry =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let (sync, mut sync_rx) = tokio::sync::mpsc::channel(64);
        let (control, control_rx) = tokio::sync::mpsc::channel(64);
        // Nothing here is about the clipboard or topology: drained so they
        // never back the fan-out up, and otherwise ignored.
        tokio::spawn(async move { while sync_rx.recv().await.is_some() {} });
        let (topology, mut topology_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move { while topology_rx.recv().await.is_some() {} });
        let fanout = SessionFanout {
            sync,
            control,
            topology,
            metrics: None,
            storage: Arc::clone(&storage),
            registry: Arc::clone(&registry),
            spool_open: false,
        };
        let loop_registry = Arc::clone(&registry);
        let rig_storage = Arc::clone(&storage);
        let task = tokio::spawn(async move {
            let metrics = Arc::new(crossover_core::Metrics::new());
            let options = loopback_options();
            let accept = InboundAccept {
                listener: &listener,
                identity: &a.identity,
                certified: &a.certified,
                storage: &storage,
                options: &options,
                replace_holdoff: std::time::Duration::ZERO,
            };
            Box::pin(hold_inbound_sessions(
                &accept,
                &fanout,
                &loop_registry,
                &metrics,
                &resume,
            ))
            .await;
        });
        ListeningRig {
            addr,
            control: control_rx,
            registry,
            storage: rig_storage,
            task,
        }
    }

    impl ListeningRig {
        /// The next session announcement or loss, skipping grants.
        async fn next_session_event(&mut self) -> crossover_core::InputControlEvent {
            use crossover_core::InputControlEvent;

            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    let event = self.control.recv().await.expect("control queue closed");
                    if matches!(
                        event,
                        InputControlEvent::SessionEstablished { .. }
                            | InputControlEvent::SessionLost { .. }
                    ) {
                        return event;
                    }
                }
            })
            .await
            .expect("no session event arrived")
        }

        /// Assert that nothing happens to any session for a while.
        async fn assert_quiet(&mut self) {
            use crossover_core::InputControlEvent;

            let quiet = tokio::time::timeout(std::time::Duration::from_millis(750), async {
                loop {
                    match self.control.recv().await {
                        Some(
                            event @ (InputControlEvent::SessionEstablished { .. }
                            | InputControlEvent::SessionLost { .. }),
                        ) => return event,
                        Some(_) => {}
                        None => std::future::pending::<()>().await,
                    }
                }
            })
            .await;
            assert!(quiet.is_err(), "the held session was disturbed: {quiet:?}");
        }

        fn live_sessions(&self) -> Vec<Uuid> {
            registry_lock(&self.registry).keys().copied().collect()
        }
    }

    /// The fix itself, over real mutual TLS: B's old session is still held
    /// when B dials again, and A ends the old one through the ordinary loss
    /// path — the control driver hears `SessionLost`, which is what releases
    /// held input — before announcing the new one, promptly rather than
    /// after a keepalive timeout.
    #[tokio::test]
    async fn the_same_peer_reconnecting_replaces_its_held_session() {
        use crossover_core::InputControlEvent;

        let a = Device::new("machine-a");
        let mut b = Device::new("machine-b");
        b.trust.add_peer(a.record()).unwrap();
        let mut rig = listening_rig(a, &[&b]).await;

        let _old = b.dial(rig.addr).await.expect("first session");
        let InputControlEvent::SessionEstablished { session: old } = rig.next_session_event().await
        else {
            panic!("the first session was not announced");
        };

        // B wakes and dials again, its old connection never closed.
        let started = std::time::Instant::now();
        let _new = b
            .dial(rig.addr)
            .await
            .expect("the reconnect was not accepted");
        let lost = rig.next_session_event().await;
        assert!(
            matches!(lost, InputControlEvent::SessionLost { session } if session == old),
            "the held session was not ended through the loss path first: {lost:?}"
        );
        let InputControlEvent::SessionEstablished { session: new } = rig.next_session_event().await
        else {
            panic!("the replacement was not announced");
        };
        assert_ne!(new, old);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "replacement took {:?}; the keepalive would have been as quick",
            started.elapsed()
        );
        assert_eq!(rig.live_sessions(), vec![new]);
        rig.task.abort();
    }

    /// The listener's half of feature/193: once this machine announces a
    /// suspend, the session it holds ends and a redial from the awake peer
    /// is not established until the resume — otherwise the machine would
    /// sleep holding a session that never heard of the suspend.
    #[tokio::test]
    async fn a_suspending_listener_holds_redials_until_it_resumes() {
        use crossover_core::InputControlEvent;

        let a = Device::new("machine-a");
        let mut b = Device::new("machine-b");
        b.trust.add_peer(a.record()).unwrap();
        let power = crossover_core::ResumeNotifier::new();
        let mut rig = listening_rig_powered(a, &[&b], power.clone()).await;

        let _held = b.dial(rig.addr).await.expect("first session");
        let InputControlEvent::SessionEstablished { session: first } =
            rig.next_session_event().await
        else {
            panic!("the first session was not announced");
        };

        power.notify_suspend();
        let lost = rig.next_session_event().await;
        assert!(
            matches!(lost, InputControlEvent::SessionLost { session } if session == first),
            "the suspend did not end the held session: {lost:?}"
        );

        // The peer redials inside the suspend window: not established.
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(1500), b.dial(rig.addr)).await;
        assert!(
            !matches!(early, Ok(Ok(_))),
            "a redial was established while suspending"
        );
        rig.assert_quiet().await;
        assert!(rig.live_sessions().is_empty());

        // After the resume it is.
        power.notify();
        let _again = b
            .dial(rig.addr)
            .await
            .expect("the redial after the resume was not accepted");
        assert!(matches!(
            rig.next_session_event().await,
            InputControlEvent::SessionEstablished { .. }
        ));
        rig.task.abort();
    }

    /// Nothing but the held peer's own identity touches the held session:
    /// an unknown device fails TLS, a connection that never completes a
    /// handshake fails on its own, and a different *trusted* peer is
    /// established and then turned away. The held session sees none of it.
    #[tokio::test]
    async fn other_connections_leave_the_held_session_alone() {
        use tokio::io::AsyncWriteExt;

        use crossover_core::InputControlEvent;

        let a = Device::new("machine-a");
        let mut b = Device::new("machine-b");
        let mut c = Device::new("machine-c");
        let mut stranger = Device::new("stranger");
        b.trust.add_peer(a.record()).unwrap();
        c.trust.add_peer(a.record()).unwrap();
        // The stranger trusts A; A has never heard of it.
        stranger.trust.add_peer(a.record()).unwrap();
        let mut rig = listening_rig(a, &[&b, &c]).await;

        let _held = b.dial(rig.addr).await.expect("first session");
        let InputControlEvent::SessionEstablished { session: held } =
            rig.next_session_event().await
        else {
            panic!("the first session was not announced");
        };

        // An unknown identity: rejected in the handshake.
        assert!(stranger.dial(rig.addr).await.is_err());
        rig.assert_quiet().await;

        // Not a TLS client at all: bytes, then gone.
        let mut junk = tokio::net::TcpStream::connect(rig.addr).await.unwrap();
        junk.write_all(b"not a handshake").await.unwrap();
        drop(junk);
        rig.assert_quiet().await;

        // A different trusted peer: authenticated, and turned away.
        let mut other = c
            .dial(rig.addr)
            .await
            .expect("a trusted peer completes the handshake before it is judged");
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), other.recv())
            .await
            .expect("the other peer was not turned away");
        assert!(ended.is_err(), "the other peer got a frame: {ended:?}");
        rig.assert_quiet().await;

        assert_eq!(rig.live_sessions(), vec![held]);
        rig.task.abort();
    }

    /// A TCP relay to `target` that connects through at once — so A has the
    /// connection, and has read its trust store for it — but carries no
    /// bytes until `release` fires: a handshake held in flight for exactly
    /// as long as a test needs.
    async fn held_relay(
        target: std::net::SocketAddr,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let (release, released) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut inbound, _) = relay.accept().await.unwrap();
            let mut outbound = tokio::net::TcpStream::connect(target).await.unwrap();
            let _ = released.await;
            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
        });
        (addr, release)
    }

    /// A peer revoked while its handshake is in flight passed the trust read
    /// taken when its connection arrived; the second read, at adoption,
    /// must turn it away. Beside a held session that matters twice: the
    /// revoked peer must neither get a session nor end the held one.
    #[tokio::test]
    async fn a_peer_revoked_during_its_handshake_is_not_adopted() {
        use crossover_core::InputControlEvent;
        use crossover_security::TrustStore;

        let a = Device::new("machine-a");
        let mut b = Device::new("machine-b");
        b.trust.add_peer(a.record()).unwrap();
        let b_id = b.identity.device_id();
        let mut rig = listening_rig(a, &[&b]).await;

        let _held = b.dial(rig.addr).await.expect("first session");
        let InputControlEvent::SessionEstablished { session: held } =
            rig.next_session_event().await
        else {
            panic!("the first session was not announced");
        };

        // B redials through the relay: A accepts and reads trust, B trusted.
        let (relay, release) = held_relay(rig.addr).await;
        let dial = tokio::spawn(async move { b.dial(relay).await.map(|_| ()) });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // Revoked mid-handshake, then the handshake is let through.
        let mut store = TrustStore::load(&*rig.storage).unwrap();
        assert!(store.remove_by_peer_id(b_id).is_some());
        store.save(&*rig.storage).unwrap();
        release.send(()).unwrap();
        let _ = dial.await;

        rig.assert_quiet().await;
        assert_eq!(rig.live_sessions(), vec![held]);
        rig.task.abort();
    }

    /// A connection that connects and then says nothing occupies the one
    /// handshake slot, and must cost the held session nothing: A keeps
    /// answering it, nothing is lost or announced, and once the
    /// establishment timeout frees the slot the held peer's own reconnect
    /// still replaces it.
    #[tokio::test]
    async fn a_stalled_handshake_does_not_disturb_the_held_session() {
        use crossover_core::InputControlEvent;

        let a = Device::new("machine-a");
        let mut b = Device::new("machine-b");
        b.trust.add_peer(a.record()).unwrap();
        let mut rig = listening_rig(a, &[&b]).await;

        let mut session = b.dial(rig.addr).await.expect("first session");
        let InputControlEvent::SessionEstablished { session: held } =
            rig.next_session_event().await
        else {
            panic!("the first session was not announced");
        };

        let stall = tokio::net::TcpStream::connect(rig.addr).await.unwrap();

        // The held session is still serviced while the slot is taken.
        session.send(MessageType::Ping.wire(), &[]).await.unwrap();
        let pong = tokio::time::timeout(std::time::Duration::from_secs(2), session.recv())
            .await
            .expect("A stopped answering the held session")
            .expect("the held session failed");
        assert_eq!(pong.message_type, MessageType::Pong.wire());
        rig.assert_quiet().await;
        assert_eq!(rig.live_sessions(), vec![held]);

        // Bounded: past the establishment timeout the slot is free again.
        tokio::time::sleep(loopback_options().establish_timeout).await;
        let _new = b
            .dial(rig.addr)
            .await
            .expect("the reconnect was not accepted");
        let lost = rig.next_session_event().await;
        assert!(
            matches!(lost, InputControlEvent::SessionLost { session } if session == held),
            "{lost:?}"
        );
        drop(stall);
        rig.task.abort();
    }

    /// A replaced session stuck inside a write to its dead socket never
    /// hears its kill switch; it is abandoned once the budget is spent, so
    /// the caller's teardown — held input released — is never held up by
    /// it for longer than that.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_session_stuck_mid_write_is_abandoned_within_its_budget() {
        use super::{DisconnectReason, REPLACE_TEARDOWN_BUDGET, end_replaced_session};

        let (kill, _watching) = watch::channel(false);
        let mut stuck = Box::pin(std::future::pending::<DisconnectReason>());
        let started = tokio::time::Instant::now();
        assert!(!end_replaced_session(stuck.as_mut(), &kill, REPLACE_TEARDOWN_BUDGET).await);
        assert_eq!(started.elapsed(), REPLACE_TEARDOWN_BUDGET);
        assert!(*kill.borrow(), "the kill switch was never fired");
    }

    /// The ordinary case: the loop hears the kill and finishes in time.
    #[tokio::test(start_paused = true)]
    async fn a_replaced_session_that_hears_its_kill_ends_cleanly() {
        use super::{DisconnectReason, REPLACE_TEARDOWN_BUDGET, end_replaced_session};

        let (kill, mut watching) = watch::channel(false);
        let mut run = Box::pin(async move {
            let _ = watching.changed().await;
            DisconnectReason::ShutdownRequested
        });
        assert!(end_replaced_session(run.as_mut(), &kill, REPLACE_TEARDOWN_BUDGET).await);
    }
}
