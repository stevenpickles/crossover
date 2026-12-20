# 0026. TLS crypto provider: aws-lc-rs, for post-quantum hybrid key exchange

Status: Accepted (2026-12-20, maintainer)
Date: 2026-12-20

## Context

Every Crossover session is TLS 1.3 over rustls, with mutual authentication
by pinned Ed25519 keys ([ADR 0003](0003-device-identity-credential.md),
[SECURITY.md](../SECURITY.md) §5). rustls does no cryptography itself; a
*crypto provider* supplies the key exchange, ciphers, signatures and
randomness. Until now that provider was **ring**, chosen in the workspace
`Cargo.toml` because it "builds on all three CI OSes with no CMake/NASM
toolchain requirements" — the alternative, aws-lc-rs, needed CMake (and
NASM on Windows) when that choice was made. rcgen, which wraps the identity
key in its self-signed certificate, was pinned to ring for the same reason.

Two things have changed.

**rustls has deprecated its ring provider.** rustls 0.23.48 marks
`rustls::crypto::ring::default_provider()` `#[deprecated]`, with the note
"no support for post-quantum algorithms". Dependabot's rustls 0.23.49 update
(PR #155) therefore fails CI, where warnings are errors. feature/215 (PR
#157) holds the line with a scoped `#[allow(deprecated)]` that points here;
that is a stopgap, not a position, and this change removes it. The
deprecation is the upstream maintainers saying where the supported path is,
and ring has no post-quantum key exchange to offer.

**The threat the deprecation is about applies to us.** A session's
confidentiality rests on its key exchange. Today's key exchange is X25519,
which a large enough quantum computer breaks. Nobody needs that computer
*now* to exploit it: an adversary who records Crossover's traffic today —
on a shared office or home network, which is exactly where it runs — can
decrypt it whenever one exists ("harvest now, decrypt later"). What
Crossover carries is unusually worth keeping: the clipboard, which routinely
holds passwords, tokens and private messages, and every keystroke typed on
the controlled machine. Those stay sensitive for years.

Authentication is a different matter. Ed25519 is equally breakable by a
quantum computer, but a signature only matters while the handshake it
authenticates is happening; recording a session today gives a future
attacker nothing to forge into. Post-quantum *authentication* would mean
replacing the identity key itself — a trust-model change, ADR 0003's
territory, and not something any of this ecosystem offers yet. It is out of
scope here.

The constraints on any change:

- **Ed25519-only and SPKI pinning unchanged.** The custom verifiers accept
  exactly one Ed25519 certificate whose SPKI fingerprint is in the trust
  store. A provider swap must not touch that.
- **No new toolchain on any CI OS** — the property ring was chosen for.
  The build is one command (`scripts/build.ps1`) on a stock runner.
- **Mixed-version pairs keep working.** The two-machine setup upgrades one
  machine at a time; 0.4.1 (ring) and the next release must handshake.
- **Dependency policy** (`deny.toml`) passes: permissive licences only,
  crates.io only, no unaddressed advisories.

## Decision

Crossover's TLS runs on the **aws-lc-rs** crypto provider, and **ring is no
longer compiled**.

- The workspace pins `rustls`, `tokio-rustls` and `rcgen` to their
  `aws_lc_rs` feature in place of `ring` (`default-features = false` kept:
  nothing else of their defaults is wanted). The `fips` feature is not
  used.
- ring is not compiled: `cargo tree -i ring --target all` prints nothing.
  It remains in `Cargo.lock` as an unselected optional dependency of
  rustls-webpki, which is how Cargo records optional dependencies and
  builds nothing. `deny.toml` now **bans** `ring`, so it cannot come back
  silently. cargo-deny checks the feature-resolved graph, not every
  lockfile entry: the ban passes as things stand, and fails (verified) as
  soon as anything turns rustls' `ring` feature back on.
- AWS-LC is always built from the source vendored in aws-lc-sys. By
  default aws-lc-sys first looks for an AWS-LC already installed on the
  build machine, through `OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR` /
  `OPENSSL_LIB_DIR` or pkg-config. If it finds one, it links that instead
  of its own checksum-locked source, and it does so silently. A committed
  `.cargo/config.toml` sets `AWS_LC_SYS_USE_SYSTEM=0` (with `force`, and
  under the target-specific names aws-lc-sys reads first), so every
  cargo invocation turns that detection off: CI, `scripts/build.ps1` and
  plain `cargo` alike. The build-script output confirms it is seen
  (`Environment Variable found 'AWS_LC_SYS_USE_SYSTEM': '0'`), and it
  stays `0` even when the shell sets it to `1`. If
  `AWS_LC_SYS_SYSTEM_DIR` is ever set as well, aws-lc-sys refuses to build
  rather than choose.
- The provider is aws-lc-rs's default provider (its TLS 1.3 cipher suites,
  signature algorithms, randomness) with **the key-exchange groups pinned**
  in `crossover-security`'s `tls.rs`, in preference order:
  1. **X25519MLKEM768** — the hybrid of X25519 and ML-KEM-768 (FIPS 203),
     the group the TLS working group, browsers and Cloudflare have
     converged on. Its secret is safe while *either* half holds, so it is
     never weaker than X25519 alone.
  2. **X25519** — the classical group, kept only so that a peer without
     the hybrid (every ring-based build: 0.4.1 and earlier) still agrees
     on a key.

  Nothing else is offered. P-256 and P-384 add no peer Crossover talks to,
  only code reachable from the network. The list is pinned rather than
  taken from the provider's default because that default moved *between
  rustls patch releases*: 0.23.46 puts X25519 first unless the
  `prefer-post-quantum` feature is on, 0.23.49 puts the hybrid first and
  adds P-384 above X25519. What Crossover offers on the wire should change
  by a decision like this one, not a lockfile refresh. A test asserts the
  list exactly.
- Everything else is unchanged: TLS 1.3 only, mutual authentication,
  `supported_verify_schemes` = Ed25519 only, SPKI pinning, the certificate
  as a semantics-free container. rcgen generates that container from the
  same PKCS#8 Ed25519 key via aws-lc-rs exactly as it did via ring; the
  existing test that the certificate's SPKI equals the identity's still
  guards it.
- The wire protocol version does not move: key exchange is TLS's business,
  below the Crossover protocol, and negotiated per handshake.

### Build requirements, as observed

aws-lc-rs's own requirements pages (aws.github.io/aws-lc-rs, "Requirements",
checked 2026-12-20) say a **non-FIPS** build needs only a C/C++ compiler on
Linux, macOS and Windows: "CMake: Never required", "Go: Never required",
"Bindgen: Never required (universal pre-generated bindings are provided)".
aws-lc-sys (0.48.0 here) chooses between three builders. A system install
it detected comes first (switched off here, see Decision). Next, its CMake
builder, used only for FIPS or when forced by `AWS_LC_SYS_CMAKE_BUILDER`.
Otherwise, the default: it compiles AWS-LC with the `cc` crate directly
("Building with: CC" in its build output). Crossover always takes the
default. The `cmake` *Rust crate*
still appears in `Cargo.lock` as an unconditional build-dependency of
aws-lc-sys, but it is only a wrapper that is compiled, not run; no CMake
binary is invoked.

The one wrinkle is **NASM on x86-64 Windows**, which AWS-LC's assembly
needs. aws-lc-sys ships prebuilt NASM objects for x86_64 Windows (MSVC and
GNU) and uses them when no `nasm` is on the PATH and either
`AWS_LC_SYS_PREBUILT_NASM=1` or the `prebuilt-nasm` feature is set. rustls'
`aws_lc_rs` feature turns `aws-lc-rs/prebuilt-nasm` on, so nothing extra is
needed in Crossover's manifests or CI. If a machine *does* have NASM
installed, aws-lc-sys uses it instead; either way the build succeeds.

To be plain about what that means: on x86-64 Windows without NASM, the
shipped `crossover.exe` links **opaque, prebuilt `.obj` files produced by
AWS**, not object code assembled from source on our machine. They come
inside the aws-lc-sys crate, so the crates.io checksum in `Cargo.lock`
covers them exactly as it covers the C source, and a changed file fails
the build. It is still binary code we trust because of where it came from,
not because we built it. Installing NASM on the build machine replaces
them with objects assembled locally from the same source; that would be
the step to take if this trust is ever judged insufficient.

Observed:

| OS | Toolchain needed beyond Rust | Result |
|---|---|---|
| Windows 11, local (x86_64-pc-windows-msvc) | MSVC Build Tools only. No CMake, NASM or Go on PATH; aws-lc-sys's build output reads "Building with: CC" and "NASM command not found", so the prebuilt objects were used | Full gate passes; `scripts/build.ps1 -SkipChocolatey` produces the portable archive |
| `windows-latest` (PR #160) | Nothing added to the workflow | fmt, clippy, build, test pass; `package (windows)` passes; aws-lc-sys compiles in ~37 s |
| `ubuntu-latest` (PR #160) | Nothing added to the workflow; the runner's system `cc` | Gate passes; aws-lc-sys compiles in ~33 s |
| `macos-latest`, aarch64-apple-darwin (PR #160) | Nothing added to the workflow; Xcode's `clang` | Gate passes; aws-lc-sys compiles in ~31 s |

The hosted runner images happen to ship CMake, so CI alone cannot prove
CMake is unused there. The local Windows build, with neither CMake nor NASM
installed, shows it, and so does aws-lc-sys's builder selection: CMake only
for FIPS or when `AWS_LC_SYS_CMAKE_BUILDER` is set, and neither applies
here. No workflow file changed.

Build-time cost: aws-lc-sys compiles a few hundred C files once per clean
build (cached thereafter by `Swatinem/rust-cache` in CI and by cargo
locally). Measured locally on the Windows development machine (16-core
Ryzen 9 5900XT), cleaning only aws-lc-sys: 36 s for a debug build and 42 s
for a release build, its build-script dependencies included. A 2- to
4-core CI runner takes proportionally longer, once per cache miss.

### Licences

aws-lc-rs is `ISC AND (Apache-2.0 OR ISC)`. aws-lc-sys declares `ISC AND
(Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0
OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` — AWS-LC is a fork of
BoringSSL, itself a fork of OpenSSL, and its LICENSE file carries each
lineage's terms. Every term is already on `deny.toml`'s allow list (MIT,
Apache-2.0, ISC, BSD-3-Clause), and every `OR` group is satisfied by one of
them, so the licence policy is unchanged. The only `deny.toml` change is the
`ring` ban described under Decision. `cargo deny --all-features check`
passes, with advisories, bans, licences and sources all `ok`. The licence
the AWS-LC LICENSE text attributes to original OpenSSL code is covered by
that SPDX declaration (OpenSSL relicensed to Apache-2.0 from 3.0); it adds no copyleft
and no obligation an MIT binary does not already carry.

AWS-LC is statically linked into `crossover.exe`, so its licence notices
now ship with the binaries. AWS-LC's LICENSE file, which covers the
BoringSSL, OpenSSL and other lineages and includes the full ISC,
Apache-2.0, MIT and BSD-3-Clause texts, is reproduced verbatim in
`packaging/THIRD-PARTY-NOTICES.txt`, together with a note on aws-lc-rs's own
licence. The build already copies that file into the portable archive and
the Chocolatey package, beside the executables.

### Mixed-version compatibility

TLS negotiates the group per handshake, so no flag day is needed:

- **New ↔ new**: both offer the hybrid first; it is chosen in the first
  flight (no HelloRetryRequest).
- **New client → old (ring) server**: rustls sends a bare X25519 key share
  alongside the hybrid one, so the ring server picks X25519 directly —
  still one round trip.
- **Old (ring) client → new server**: the ring client offers X25519, P-256,
  P-384 with an X25519 share; the new server accepts X25519.

The old-peer cases are classical, as every connection is today; the
protection arrives when both ends are updated.

Tested two ways. In `tls.rs`'s handshake tests, permanently: a peer built
with exactly ring's offer (X25519, P-256, P-384; the three TLS 1.3 suites),
on this build's backend, against a current peer in both directions — each
completes a full handshake on X25519, with the pinned identity verified.
An unpaired client is refused by both a current server and a ring-era
one, and the tests assert the error is the pin check's
(`ApplicationVerificationFailure`), not some other handshake failure. Two
current peers negotiate X25519MLKEM768 with no retry. Only the *offer* crosses the wire, so this
stands in for an old build. And once, during this change, against **the
genuine ring provider of rustls 0.23.46** — the exact provider 0.4.1 ships —
by temporarily enabling rustls' `ring` feature in a dev build:

```
ring client -> aws server: group=Some(X25519) kind=Some(Full) suite=Some(TLS13_AES_256_GCM_SHA384)
aws client -> ring server: group=Some(X25519) kind=Some(Full) suite=Some(TLS13_AES_256_GCM_SHA384)
aws->aws:                  group=Some(X25519MLKEM768) kind=Some(Full) suite=Some(TLS13_AES_256_GCM_SHA384)
```

That experiment is not kept: keeping it would keep ring (and a deprecated
API) in the test build, which is what this ADR removes.

**No re-pairing on upgrade.** Peers pin the SPKI of the certificate a
machine presents, and rcgen now builds that certificate on aws-lc-rs
instead of ring. A golden-vector test checks that nothing about it moved.
It takes a fixed Ed25519 seed, builds the presented certificate, and
asserts that its SPKI fingerprint and its raw public key equal constants
computed by running the same test on the pre-change (ring) code. A
provider that changed a byte of the key encoding would fail that test
rather than break every existing pairing.

## Alternatives Considered

- **Stay on ring, suppress the deprecation (feature/215's stopgap).** Keeps
  the build as it is, but every recorded session stays decryptable by a
  future quantum adversary, and Crossover rides an API its upstream has
  told users to leave. ring has no ML-KEM and no stated plan for one. A
  reasonable bridge for a week; not a decision.
- **Pin rustls below 0.23.48.** Same exposure, plus it freezes security
  fixes in the TLS stack. Rejected outright.
- **ring for everything, plus a hand-assembled provider taking ML-KEM from
  a pure-Rust crate (RustCrypto `ml-kem`) behind rustls'
  `SupportedKxGroup`.** Avoids C, but makes Crossover the author and
  maintainer of a post-quantum TLS key-exchange implementation — the hybrid
  combiner, encodings, and constant-time handling — in a security-first
  project whose rule is to use mature commodity crypto. rustls' own docs
  point the other way. Rejected.
- **rustls-post-quantum, or a third-party provider (e.g.
  rustls-rustcrypto).** rustls-post-quantum was a thin layer over aws-lc-rs
  whose group has since moved into rustls' own aws-lc-rs provider; the
  pure-Rust providers describe themselves as experimental. aws-lc-rs is
  rustls' default provider, the one its maintainers test and recommend.
- **Default provider without pinning the groups.** Simpler, but lets a
  patch release change what is offered (it already has — see Decision) and
  keeps P-256/P-384 enabled for no peer. Rejected for the pinned list.
- **aws-lc-rs with the `fips` feature.** Needs CMake and Go on every OS,
  the very toolchain cost ring was chosen to avoid, for a certification
  Crossover does not claim. Rejected.

## Consequences

- Easier: Crossover's traffic gains forward secrecy against a quantum
  adversary between updated peers, at no configuration cost; the TLS stack
  is on rustls' default, best-supported provider; Dependabot's rustls
  updates (PR #155) can land without a suppressed deprecation; feature/215's
  `#[allow(deprecated)]` is gone with the call it covered.
- Harder: the build now compiles C (AWS-LC) where ring compiled mostly
  assembly and a little C. On every CI OS that needs only the compiler the
  Rust toolchain already relies on; no CMake, NASM or Go. A clean build of
  aws-lc-sys adds time once per cache miss. A future aws-lc-sys that drops
  prebuilt NASM objects, or makes CMake mandatory again, would surface as a
  CI failure on Windows, not silently.
- The handshake is larger: the hybrid key share adds about 1.2 KB to the
  ClientHello and 1.1 KB to the ServerHello, once per connection. Irrelevant
  on a LAN; no effect on the input path, which runs over the established
  session.
- Unsafe/native surface: AWS-LC is C, as ring's core already partly was. It
  is a widely deployed, actively fuzzed and formally verified-in-parts
  library maintained by AWS; Crossover adds no `unsafe` of its own.
- Not addressed: post-quantum *authentication* (the Ed25519 identity), for
  the reasons in Context. If a pinned post-quantum or hybrid signature
  scheme becomes practical in rustls, it is a trust-model change and needs
  its own ADR superseding the relevant part of ADR 0003.
- Old peers get no new protection until upgraded; a session with one is
  exactly as secure as it was. Nothing forces or detects the classical
  fallback today. Refusing classical key exchange would be a later,
  separate decision, once every supported release offers the hybrid.
