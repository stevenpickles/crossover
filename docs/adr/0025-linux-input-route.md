# 0025. Linux input route: Mutter's own remote-desktop and input-capture sessions, spoken to through `libei`

Status: Proposed
Date: 2026-12-20

**Unverified on hardware.** This is the paper half of the Phase 9.2
input-route spike. Its findings come from the specifications, the GNOME 46
source, and other projects' reports, not from a run on Ubuntu 24.04. It is
accepted only once a Ubuntu 24.04 machine or VM passes the checks listed at
the end.

## Context

[platform-risks-linux.md](../platform-risks-linux.md) L-1: under Wayland
the compositor is the display server, and it gives an ordinary client no
global input and no global pointer position. The input half of the
product (`InputCapture`, `InputInjector`, `DisplayInfo`'s
`cursor_position`, `CursorMask`) needs a route around that. The route
also decides L-3 (privilege), L-6 (geometry), L-7 (cursor hide), and L-8
(key codes), so it is chosen before any Linux code is written
([ROADMAP.md](../ROADMAP.md) Phase 9.2, item 1).

**Target:** Ubuntu 24.04 LTS on its default GNOME Wayland session. Its
current packages, from the Launchpad archive, are mutter 46.2,
gnome-shell 46.0, xdg-desktop-portal 1.18.4, xdg-desktop-portal-gnome
46.2, and libei 1.2.1.

**The route must meet all three of these requirements** (maintainer,
2026-09-28):

- **(a)** Capture global keyboard and pointer input, and suppress it
  locally while the cursor is "away" on the peer. Inject input. Track the
  cursor's absolute position, which edge crossing needs.
- **(b)** Survive unattended startup (reboot, login, a systemd user unit)
  with no consent prompt for the user to click.
- **(c)** Whatever privilege that takes is recorded, not incurred
  silently.

An X11 session is the fallback only if no Wayland route meets all three.
Security is still priority #1 ([SPECIFICATION.md](../SPECIFICATION.md)
§2), so where two routes meet (a)–(c), the one granting less wins.

### What was found

**1. The portals: `RemoteDesktop` for injection, `InputCapture` for
capture.** Both hand the application an EIS file descriptor that it
drives with `libei`. This is the sanctioned route, and it is what
Deskflow and lan-mouse use on GNOME today.

- **Injection persists.** The [RemoteDesktop
  portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html)
  v2 takes `persist_mode` and `restore_token` on `SelectDevices`. A token
  is single-use, and each `Start` returns a new one. GNOME's backend has
  supported persistence since xdg-desktop-portal-gnome MR !88 (August
  2023, so GNOME 45 and later, which includes 46). The date is reported
  by a [third-party issue](https://github.com/agent-sh/computer-use-linux/issues/185);
  it was **not** confirmed against GNOME's GitLab, which refused automated
  fetches. That issue reports, on GNOME 50, a remembered grant restoring
  with no dialog. Nobody reports a restore surviving a **reboot** for a
  host (non-Flatpak) application, and this ADR has not confirmed it.
- **Capture does not persist on GNOME.** The [InputCapture
  portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.InputCapture.html)
  gained `persist_mode`/`restore_token` in its v2 (`CreateSession2` +
  `Start`). The frontend change merged in February 2026
  ([xdg-desktop-portal#1898](https://github.com/flatpak/xdg-desktop-portal/pull/1898)).
  GNOME's backend does not implement it: on GNOME 50
  (xdg-desktop-portal 1.21.1, xdg-desktop-portal-gnome 50.0) the
  interface still reports v1 and the backend has no `Start`
  ([lan-mouse#515](https://github.com/feschber/lan-mouse/pull/515),
  [lan-mouse#541](https://github.com/feschber/lan-mouse/pull/541),
  October 2026). [Deskflow#8032](https://github.com/deskflow/deskflow/issues/8032)
  named compositor integration as the missing piece. It was closed in May
  2026 as a duplicate, with the maintainer saying Deskflow's side of the
  fix had landed in `master`. That is the client half, and it does not
  change what GNOME's backend implements. Ubuntu 24.04's
  portal (1.18.4) predates even the frontend change. **On 24.04, every
  capture session asks the user, so this route fails (b).**
- **Every lock costs a session.** In gnome-shell 46 the lock screen's
  session mode disallows screencast, and gnome-shell then *inhibits*
  remote access. In Mutter that **closes every remote-desktop and
  input-capture session** and refuses new ones until unlock
  ([`main.js`](https://github.com/GNOME/gnome-shell/blob/gnome-46/js/ui/main.js),
  [`sessionMode.js`](https://github.com/GNOME/gnome-shell/blob/gnome-46/js/ui/sessionMode.js),
  [`meta-dbus-session-manager.c`](https://github.com/GNOME/mutter/blob/fe8d2be3f90f89f286c89b164c94a4f86552bc97/src/backends/meta-dbus-session-manager.c#L436-L457)).
  On the portal route, that is one more consent prompt after every unlock,
  as well as after every login. (This is read from the source; the portal
  side's re-prompt has not been observed.)
- **Cursor tracking** fits ADR 0009's model better than the name
  suggests. The compositor does the edge detection. The application sets
  **pointer barriers** on the outer edges of the desktop's zones, and
  when the pointer crosses one, capture activates with the **cursor
  position** and the barrier id. While capture is active, the application
  receives relative motion, keys, buttons and scroll over EIS. Local
  delivery is suppressed. `Release` takes a suggested cursor position, and
  Mutter 46 honours it with a pointer warp
  ([`meta-input-capture-session.c`](https://github.com/GNOME/mutter/blob/fe8d2be3f90f89f286c89b164c94a4f86552bc97/src/backends/meta-input-capture-session.c#L999-L1037)).
  No continuous cursor position exists outside capture. It is needed at
  only two moments: the crossing out, which activation reports, and the
  return, which `Release` sets.

**2. Mutter's own D-Bus APIs, the ones the portal backend calls.**
xdg-desktop-portal-gnome implements both portals by calling
`org.gnome.Mutter.RemoteDesktop` and `org.gnome.Mutter.InputCapture` on
the user's session bus. **The consent dialog lives in the portal backend,
not in Mutter.** In Mutter 46, `CreateSession` on either interface checks
only one thing, that remote access is not inhibited. It has no caller
allowlist. Mutter 46 has no access checker at all. Mutter 48 and later add
one (`MetaDbusAccessChecker`), which guards other interfaces, such as the
service channel and accessibility. The remote-desktop, input-capture and
session-manager code does not use it, on 48 or on `main`. After creation, only the creating D-Bus connection may drive a
session ([`meta-dbus-session-manager.c`
L335–L360](https://github.com/GNOME/mutter/blob/fe8d2be3f90f89f286c89b164c94a4f86552bc97/src/backends/meta-dbus-session-manager.c#L335-L360),
[`meta-remote-desktop-session.c`
`check_permission`](https://github.com/GNOME/mutter/blob/fe8d2be3f90f89f286c89b164c94a4f86552bc97/src/backends/meta-remote-desktop-session.c#L576-L582)).
Mutter's `main` (GNOME 51 development) has the same shape. A third-party
pull request ([cmux#56537](https://github.com/manaflow-ai/cmux/pull/56537))
asserts the same, but says itself that its code was never compiled or run
on a real GNOME session, so it is not corroboration. **The no-dialog claim
rests on this source reading, and on check 1.**

- **The cost is stability, not privilege.** The introspection XML says
  both APIs are "private and not intended to be used outside of the
  integrated system that uses libmutter. No compatibility between versions
  are promised"
  ([`org.gnome.Mutter.RemoteDesktop.xml`](https://github.com/GNOME/mutter/blob/gnome-46/data/dbus-interfaces/org.gnome.Mutter.RemoteDesktop.xml)).
  On an LTS, Mutter stays on 46 for the release's life. The next LTS
  needs this check again.
- **Absolute injection needs no screencast.** A remote-desktop session
  with no screencast attached gives its EIS absolute device one region per
  logical monitor, in the global logical layout, and refreshes them when
  monitors change
  ([`meta-remote-desktop-session.c`
  L365–L438](https://github.com/GNOME/mutter/blob/fe8d2be3f90f89f286c89b164c94a4f86552bc97/src/backends/meta-remote-desktop-session.c#L365-L438)).
  So `place_cursor` has a direct absolute route.
- **Key codes** both ways are evdev codes. Capture forwards
  `clutter_event_get_event_code`, and an EIS keyboard is evdev by
  definition. Mutter also sends its XKB keymap.
- **Escape.** Mutter has its own keybinding that cancels any active
  capture, `cancel-input-capture`, defaulting to `<Super><Shift>Escape`
  ([gschema](https://github.com/GNOME/mutter/blob/gnome-46/data/org.gnome.mutter.gschema.xml.in)).
  It is a compositor-side way out that does not depend on Crossover
  behaving.
- **Injected motion very probably triggers barriers.** Mutter 46's own
  test of input-capture barriers (`meta_test_input_capture_barriers` in
  [`src/tests/input-capture-tests.c`](https://github.com/GNOME/mutter/blob/gnome-46/src/tests/input-capture-tests.c))
  crosses the barrier with a `ClutterVirtualInputDevice`. That is the
  kind of device a remote-desktop session injects through. So a process
  holding a remote-desktop session can likely start capture with no human
  movement. Check 6 confirms or refutes it.
- **Visibility.** Both session types register a remote-access handle with
  Mutter. gnome-shell 46's screen-sharing indicator shows such a handle,
  and clicking it stops the session
  ([`remoteAccess.js`](https://github.com/GNOME/gnome-shell/blob/gnome-46/js/ui/status/remoteAccess.js)).
  An input-capture session registers its handle only while capture is
  **activated**. The indicator's source suggests it shows for a
  remote-desktop session once started, even with no screencast. That is
  **likely, per source, and to be confirmed by check 5**.
- **Locking** behaves exactly as on the portal route: sessions close and
  cannot be re-created until unlock, with no prompt either way.

**3. Kernel devices: `evdev` for capture, `uinput` for injection.**
`EVIOCGRAB` on each `/dev/input/event*` device suppresses delivery to the
compositor, and a `uinput` device injects beneath it. It works under any
compositor. On Ubuntu 24.04, systemd 255's default rules make
`/dev/input/event*` `root:input` mode 0660
([`50-udev-default.rules.in`](https://github.com/systemd/systemd/blob/v255/rules.d/50-udev-default.rules.in)).
`/dev/uinput` gets no rule, and so keeps the kernel's `root` 0600. The
route therefore needs **`input`-group membership plus a shipped udev rule
for `uinput`**, or a root helper. Either way, what it grants is
**system-wide**:

- every keystroke on the machine, including the GDM greeter, the lock
  screen's password, other users' sessions and virtual consoles;
- the ability to synthesize input into all of them;
- for *every* process the user runs, not only Crossover, for as long as
  the membership lasts.

The kernel reports motion, not position, so (a)'s cursor tracking needs a
compositor-side helper (route 4). There is no cursor hide. Device hotplug
has to be followed by hand.

**4. A GNOME Shell extension.** It runs inside the compositor:
`global.get_pointer()` for position, Clutter virtual input devices to
inject, a modal grab with captured events to capture. All of this is
plausible, and none of it is tried here. Extensions are enabled through
gsettings with no prompt, so (b) holds. But an extension runs with the
compositor's full authority, its D-Bus surface would be ours to secure,
and extensions break across GNOME releases.

**5. An X11 session ("Ubuntu on Xorg").** XTest injects, XInput2 raw
events plus `XGrabPointer`/`XGrabKeyboard` capture and suppress, and
`XQueryPointer` tracks the cursor, all without privilege or prompt. It
meets (a)–(c), but only because X11 gives *every* client that power, so
any X client can keylog. It is also not the default session, and it is
ending: Ubuntu 25.10 [dropped GNOME on
Xorg](https://discourse.ubuntu.com/t/ubuntu-25-10-drops-support-for-gnome-on-xorg/62538),
and GNOME 50, which Ubuntu 26.04 LTS ships, [has no X11 session at
all](https://www.theregister.com/2026/03/19/gnome_50/).

### Scoring

| Route | (a) capture · inject · track | (b) unattended, no prompt | (c) privilege | Security |
|---|---|---|---|---|
| 1. Portals + `libei` | Yes. Barriers give the crossing position; `Release` places the return | **No.** InputCapture cannot persist on GNOME 46 (or 50): a prompt at every login and after every unlock | None | Best: the user consents |
| 2. Mutter's D-Bus + `libei` | Yes, as route 1 | **Yes.** No dialog exists on this path; re-created after unlock | None beyond the user's own session. Relies on a private API and skips the portal's consent | The user's own unlocked session only; nothing at GDM, the lock screen, or other sessions |
| 3. `evdev` + `uinput` (+ 4 for position) | Partly: no cursor position without route 4, no cursor hide | Yes | `input` group + a `uinput` udev rule, or a root helper | Worst: system-wide observation and synthesis, including passwords at GDM and the lock screen, for every process of the user |
| 4. Shell extension as foundation | Plausible, untried | Yes | Code inside the compositor | Fragile across releases; full compositor authority |
| 5. X11 session | Yes | Yes | None, because X11 isolates nothing | Any X client can keylog; no GNOME X11 session after 24.04 |

## Decision

**On GNOME Wayland, Crossover drives input through Mutter's own
`org.gnome.Mutter.InputCapture` and `org.gnome.Mutter.RemoteDesktop`
sessions on the user's session bus, speaking `libei` on the EIS
connections they hand out. It uses no portal, no kernel device, no
extension, and no privilege beyond the user's own session.** The portal's
consent dialog is not shown. Crossover's own consent replaces it, which
is recorded below and in SECURITY.md T27.

1. **Capture (`InputCapture`).** Create one input-capture session for
   pointer and keyboard. Set pointer barriers on the segments of the
   desktop's outer edge where the drawn layout ([ADR
   0018](0018-drawn-display-topology.md)) puts a crossing, and arm it
   with `Enable`. A barrier hit is the crossing. The activation's cursor
   position and barrier id give the edge and the fraction ADR 0009 sends.
   While capture is active, EIS delivers relative motion, keys, buttons
   and scroll, and the compositor suppresses them locally. Control
   returning calls `Release` with the cursor position the return maps
   to. Mutter's `Deactivated`/`Disabled` signals, a closed session, or a
   dropped EIS connection all mean capture was lost. Each one fails closed
   as in ADR 0007: control is released and `is_capturing()` reads false.
   Mutter's `<Super><Shift>Escape` stays available as a compositor-side
   escape, alongside Crossover's own.
2. **Injection (`RemoteDesktop`).** Create a remote-desktop session
   **only while a peer holds control of this machine**, and close it when
   control ends. That keeps any indicator truthful and means nothing is
   held while idle. Relative motion, keys, buttons and scroll go through
   its EIS devices, and `place_cursor` uses the absolute device's regions,
   which are the logical monitors in the global layout. A release-all on
   teardown happens before the session closes, as on Windows (FR-4.4).
3. **Cursor position.**
   - On the **controlling** side, the compositor's barrier does the edge
     detection, and the activation reports the position.
   - On the **controlled** side, the machine places the cursor itself,
     with absolute injection from a position it integrates and clamps to
     its own layout, so it knows where the cursor is and can detect the
     return edge.
   - `DisplayInfo::cursor_position` outside both cases has no source on
     this route. How the core's edge detector consumes barrier events
     instead of polling is a Core-slice design question. It may need a
     defaulted trait method or an amendment to ADR 0009, and it is not
     settled here.
4. **Geometry** comes from the zones the capture session reports, with
   Mutter's `org.gnome.Mutter.DisplayConfig` for per-monitor identity,
   scale and names. That is the same session bus and the same kind of
   private API. **One key mapping** (HID usage ↔ evdev code) serves both
   directions (L-8).
5. **Detection, refusal, and the lock.**
   - At startup, Crossover checks for the two interfaces and their
     versions. If they are missing, or refuse with anything other than
     "inhibited", input is **refused with a logged reason**. Crossover
     never falls back silently, and the clipboard-only mode macOS used
     before its input slice stays available.
   - An "inhibited" refusal or a session closed by the lock is the
     **lock-screen case**. It is the Linux form of `can_inject() == false`:
     the grant is given back, and sessions are re-created after unlock with
     no prompt. Crossover does not drive the GNOME lock screen. An
     equivalent of ADR 0024 would need its own ADR.
6. **Startup.** A systemd **user** unit bound to `graphical-session.target`.
   GNOME 46's session is systemd-managed, so the session bus and Mutter
   exist when the unit starts. Nothing runs before login, and nothing
   runs as root, as with macOS ([ADR
   0022](0022-macos-unattended-launch-agent.md)). Lingering gives a unit
   no compositor to talk to, so it is not the mechanism (L-5).
7. **Bindings are chosen in the Core slice, inside
   `crossover-platform-linux`.** The candidates are `zbus` for D-Bus and
   either `reis`, a pure-Rust implementation of the EI protocol, or the C
   `libei` through FFI. The choice gets an ADR if it adds meaningful
   `unsafe`.
8. **The portal route stays the documented alternative**, behind the same
   trait implementation. If a future GNOME restricts the private
   interfaces, or another desktop is added, the same `libei` code runs on
   a portal-issued EIS descriptor. It becomes viable unattended once the
   compositor implements InputCapture v2's persistence. The private route
   is used because no sanctioned route meets (b) today, not as a
   preference. It is to be re-judged whenever GNOME ships InputCapture
   persistence.

## Alternatives Considered

**The portals (route 1).** This is the sanctioned design, and the one
Crossover would prefer. It is rejected for Ubuntu 24.04 because it fails
(b): GNOME has no persistence for InputCapture, so the user would answer a
dialog at every login and after every unlock. Injection alone could
persist through a restore token, but tokens are single-use, so a crash
between `Start` and saving the new token puts a dialog in front of the
next unattended start. Kept as the fallback (point 8).

**Mixing the two:** the portal for injection with a restore token, and
Mutter's private API for capture. This would use the sanctioned path where
one works. It is not chosen because it carries both routes' costs: the
private-API dependency remains, and injection adds the single-use-token
failure mode and a stored token. Offered to the maintainer as an open
question.

**Kernel devices (route 3).** This is the only route that works
regardless of compositor, and the route L-1 expected to need. It is
rejected because it grants far more than it needs: observing and
synthesizing input **system-wide**, including the greeter, the lock
screen's password, and other users' sessions, for every process of the
user. It still needs a compositor helper for (a), and has no cursor hide.
Route 2 meets (a) and (b) with none of that, so route 3's privilege buys
nothing on the target. It stays the answer to consider for a compositor
that offers neither interface, by a new ADR.

**A GNOME Shell extension as the foundation (route 4).** Rejected. It
runs inside the compositor with all its authority, it is untested, and it
breaks across GNOME releases (L-1 already said "a complement, not a
foundation"). It remains the candidate if the Core slice finds a gap route
2 cannot fill, such as a continuous cursor position or a cursor hide. Such
an extension would be read-only, and would be added by amendment.

**The X11 session (route 5).** It meets (a)–(c) only by having no input
isolation at all, it is not the target session, and it does not exist on
the next LTS. The roadmap makes it the fallback only if no Wayland route
meets all three, and route 2 does.

## Consequences

**No install-time privilege.** There is no group membership, no udev
rule, no setuid helper, and no root process. The first run is "install,
log in", not "install, add a rule, log out and back in" (L-3's feared
consequence does not arise on this route).

**The capability is the user session's, and Crossover stops asking for
it.** Any unsandboxed process running as the user on GNOME 46 can already
open these sessions without a prompt. Flatpak and Snap applications are
excluded, because their session bus is filtered. Crossover does not create that exposure, but it
does decide to use it without the dialog the portal shows. The
replacement consent is explicit and recorded:

- installing the user unit;
- pairing;
- the per-peer `keyboard`/`mouse` grants on the controlled machine
  ([ADR 0021](0021-input-permissions-guard-the-controlled-machine.md));
- GNOME's indicator while a session is held, if check 5 confirms it
  shows (likely, per source);
- Mutter's capture escape.

[SECURITY.md](../SECURITY.md) T27 (Proposed) records it.

**Scope is narrower than any alternative.** The scope is the user's own
unlocked Wayland session: never the greeter, never the lock screen, never
another user's session. Locking closes everything.

**A private-API dependency.** No compatibility is promised. This is
contained by pinning to the LTS's Mutter 46, by checking the interface
version at startup and refusing observably, and by the portal fallback
(point 8). Ubuntu carries patches on mutter (46.2-1ubuntu0.24.04.x). Their
effect on these interfaces has **not been checked**.

**The core loses a little uniformity.** Edge detection on Linux is
reported by the compositor, not polled. The Core slice decides how that
enters the platform-neutral detector (Decision point 3).

**Cursor hide (L-7) is unresolved.** Nothing found shows Mutter hiding the
pointer during capture, and there is no client API to hide it globally.
`CursorMask` stays the no-op until hardware shows otherwise.

**To verify on Ubuntu 24.04 (GNOME Wayland, a machine or VM) before this
is accepted.** A Python or `busctl` script is enough for most of these;
no Crossover code is needed:

1. A process with no Flatpak app ID creates an
   `org.gnome.Mutter.RemoteDesktop` session and an
   `org.gnome.Mutter.InputCapture` session on the session bus, connects
   to EIS for each, and **no dialog appears**. Run once from a terminal
   and once from a systemd user unit after a reboot and auto-login or
   ordinary login.
2. Capture: a barrier on an outer edge activates capture and reports a
   cursor position on the barrier. Relative motion, keys, buttons and
   scroll arrive over EIS and do **not** act locally. `Release` with a
   position warps the pointer there. `<Super><Shift>Escape` cancels
   capture. Killing the capturing process returns local input
   immediately, with nothing stuck.
3. Injection: relative and absolute motion, keys, buttons and scroll
   land, including into an XWayland window. Absolute coordinates match
   the logical layout, with two monitors at different scales and
   fractional scaling on (L-6).
4. Locking: on lock, both sessions close, and `CreateSession` is refused
   while locked. After unlock, they are re-created with no prompt.
5. What gnome-shell shows: the indicator for an injection-only session and
   for an activated capture, and whether clicking it stops each session.
6. Whether the pointer is visible during capture (L-7), and whether
   barriers or capture react to *injected* motion on the same machine.
7. Key codes on a non-US layout through capture and injection (L-8).
8. For the record, route 1 on the same machine: the InputCapture portal
   prompts at each start and after each unlock, and a RemoteDesktop
   restore token survives a reboot for a host application or does not.

## Open questions for the maintainer

1. **Is using Mutter's private D-Bus APIs acceptable?** They carry no
   compatibility promise, and using them skips the portal's consent. The
   alternative that meets (b) today costs system-wide privilege (route
   3).
2. **Portal for injection, private API for capture**, or the private API
   for both (as decided)?
3. If check 5 shows **no indicator** for an injection session, does
   Crossover need its own visible signal that a peer is driving this
   machine?
4. The controlled side's cursor position is self-tracked, not read
   (Decision point 3). Is an ADR 0009 amendment the right home for "the
   compositor reports the crossing" on Linux?
