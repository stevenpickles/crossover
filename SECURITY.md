# Security Policy

## Supported versions

Crossover is pre-1.0 software under active development. Only the most
recent release is supported: fixes land on `main` and ship in the next tag,
and earlier tags are not patched.

| Version | Supported |
|---------|-----------|
| 0.5.0   | ✅ |
| 0.4.1   | ❌ |
| 0.4.0   | ❌ |
| 0.3.0   | ❌ |
| 0.2.0   | ❌ |
| 0.1.0   | ❌ (the first release) |

Both machines must speak the same wire protocol version; before 1.0 the
minimum accepted version moves with the maximum, so a pair whose versions
differ refuses at the handshake rather than establishing a session that
fails later. Releases that share a protocol version interoperate: 0.4.x
and 0.5.0 are both on version 7 and connect, but only two 0.5.0 machines
use post-quantum key exchange, so upgrade both.

Binaries are **not code-signed** yet, so Windows SmartScreen will warn about
them; verify the SHA-256 published with each release rather than trusting
the download alone.

## Reporting a vulnerability

Please report suspected vulnerabilities privately via
[GitHub Security Advisories](../../security/advisories/new) rather than
opening a public issue. Include reproduction steps and impact where
possible.

You can expect an acknowledgement within a reasonable time, and coordinated
disclosure once a fix is available.

## Security design

Crossover's threat model, trust model, pairing design, and security
invariants are documented in [docs/SECURITY.md](docs/SECURITY.md).

Since 0.2.0 a paired peer can, **with an explicit per-peer grant that is off
by default**, cause files to be written into a protected spool directory;
[docs/SECURITY.md](docs/SECURITY.md) §7 documents that surface and its
invariants. Since 0.3.0 every other per-peer permission is enforced too —
clipboard in each direction, and keyboard and pointer on the machine being
controlled — each on by default at pairing and narrowed with `crossover
peers` (docs/SECURITY.md §4). Since 0.4.0 a paired peer can, **with an
administrator's machine switch and an explicit per-peer grant, both off by
default**, drive the controlled machine's sign-in screen and UAC prompts
through a SYSTEM input injector (docs/SECURITY.md T25, ADR 0024).
