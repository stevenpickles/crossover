//! TLS credential handling (ADR 0003, docs/SECURITY.md §5).
//!
//! The identity keypair is the identity; the X.509 certificate generated
//! here is nothing but TLS's native container for it. Certificate fields —
//! subject, validity, extensions — carry **no trust semantics**, and
//! verification (this module's pinned verifiers) compares only the SPKI
//! fingerprint against the trust store.

use std::collections::HashSet;
use std::sync::Arc;

use ed25519_dalek::pkcs8::EncodePrivateKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::identity::{DeviceIdentity, SpkiFingerprint};
use crate::trust::TrustStore;

/// Failures in TLS credential construction or peer certificate handling.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum TlsError {
    /// Converting the identity key into PKCS#8 failed.
    #[error("identity key conversion failed: {reason}")]
    IdentityKey { reason: String },

    /// Generating the self-signed certificate container failed.
    #[error("certificate generation failed: {reason}")]
    CertificateGeneration { reason: String },

    /// A peer certificate could not be parsed or is structurally
    /// unacceptable. Network input: fail closed.
    #[error("invalid peer certificate: {reason}")]
    InvalidPeerCertificate { reason: String },

    /// Building a rustls configuration failed.
    #[error("TLS configuration failed: {reason}")]
    Config { reason: String },
}

/// The local identity in TLS-presentable form: the Ed25519 key wrapped in
/// a minimal self-signed certificate (ADR 0003).
///
/// The certificate is regenerated freely (e.g., each process start);
/// peers pin the key's SPKI fingerprint, so regeneration never breaks
/// trust.
pub struct CertifiedIdentity {
    certificate: CertificateDer<'static>,
    private_key: PrivateKeyDer<'static>,
    fingerprint: SpkiFingerprint,
}

impl Clone for CertifiedIdentity {
    /// Manual because `PrivateKeyDer` offers `clone_key()` rather than
    /// `Clone`; semantics are identical (same credential, same key).
    fn clone(&self) -> Self {
        Self {
            certificate: self.certificate.clone(),
            private_key: self.private_key.clone_key(),
            fingerprint: self.fingerprint,
        }
    }
}

impl std::fmt::Debug for CertifiedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertifiedIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl CertifiedIdentity {
    /// Wrap `identity`'s keypair in a fresh self-signed certificate.
    ///
    /// Invariant checked before returning: the certificate's SPKI
    /// fingerprint equals the identity's — a container that changed the
    /// key would silently break pinning, so it is verified here rather
    /// than trusted.
    ///
    /// # Errors
    ///
    /// [`TlsError::IdentityKey`] if PKCS#8 conversion fails;
    /// [`TlsError::CertificateGeneration`] if rcgen fails or produced a
    /// certificate whose SPKI does not match the identity.
    pub fn from_identity(identity: &DeviceIdentity) -> Result<Self, TlsError> {
        // Ed25519 private key → PKCS#8 DER (zeroized on drop by pkcs8).
        let pkcs8 = identity
            .signing_key()
            .to_pkcs8_der()
            .map_err(|e| TlsError::IdentityKey {
                reason: e.to_string(),
            })?;

        let key_pair =
            rcgen::KeyPair::try_from(pkcs8.as_bytes()).map_err(|e| TlsError::IdentityKey {
                reason: e.to_string(),
            })?;

        // Minimal params: no subject names, no extensions of meaning. The
        // certificate is a carrier, not a credential (ADR 0003).
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| {
            TlsError::CertificateGeneration {
                reason: e.to_string(),
            }
        })?;
        let certificate =
            params
                .self_signed(&key_pair)
                .map_err(|e| TlsError::CertificateGeneration {
                    reason: e.to_string(),
                })?;
        let certificate_der = certificate.der().clone().into_owned();

        let fingerprint = certificate_spki_fingerprint(&certificate_der)?;
        let expected = identity
            .spki_fingerprint()
            .map_err(|e| TlsError::IdentityKey {
                reason: e.to_string(),
            })?;
        if fingerprint != expected {
            return Err(TlsError::CertificateGeneration {
                reason: format!(
                    "generated certificate SPKI {fingerprint} does not match \
                     identity SPKI {expected}"
                ),
            });
        }

        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()));
        Ok(Self {
            certificate: certificate_der,
            private_key,
            fingerprint,
        })
    }

    /// The certificate to present during handshakes.
    #[must_use]
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// The private key in rustls form (crate-internal: only the config
    /// builders in this module may take it).
    pub(crate) fn private_key(&self) -> PrivateKeyDer<'static> {
        self.private_key.clone_key()
    }

    /// This identity's SPKI fingerprint (matches
    /// [`DeviceIdentity::spki_fingerprint`]).
    #[must_use]
    pub fn fingerprint(&self) -> SpkiFingerprint {
        self.fingerprint
    }
}

/// Extract the SPKI SHA-256 fingerprint from a certificate in DER form.
///
/// This is the identity a peer *actually presented*, used both by the
/// pinned verifiers during handshakes and by the session layer to name
/// the peer afterwards.
///
/// # Errors
///
/// [`TlsError::InvalidPeerCertificate`] for undecodable DER or trailing
/// bytes (network input: strict, fail closed).
pub fn certificate_spki_fingerprint(
    cert: &CertificateDer<'_>,
) -> Result<SpkiFingerprint, TlsError> {
    let (rest, parsed) =
        X509Certificate::from_der(cert.as_ref()).map_err(|e| TlsError::InvalidPeerCertificate {
            reason: format!("undecodable X.509: {e}"),
        })?;
    if !rest.is_empty() {
        return Err(TlsError::InvalidPeerCertificate {
            reason: format!("{} trailing bytes after certificate", rest.len()),
        });
    }
    let spki_der = parsed.tbs_certificate.subject_pki.raw;
    let digest: [u8; 32] = Sha256::digest(spki_der).into();
    Ok(SpkiFingerprint(digest))
}

/// The pinned-peer check shared by both verifier directions
/// (docs/SECURITY.md §5): exactly one certificate, decodable, whose SPKI
/// fingerprint is in the trust snapshot. Everything else rejects.
#[derive(Debug)]
struct PinnedPeerCheck {
    trusted: HashSet<SpkiFingerprint>,
    provider: Arc<CryptoProvider>,
}

impl PinnedPeerCheck {
    fn from_store(trust: &TrustStore, provider: Arc<CryptoProvider>) -> Self {
        Self {
            trusted: trust
                .peers()
                .iter()
                .map(super::trust::TrustedPeer::fingerprint)
                .collect(),
            provider,
        }
    }

    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        // There is no chain in this system (ADR 0003): a peer presenting
        // intermediates is not a Crossover peer.
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        let fingerprint = certificate_spki_fingerprint(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if self.trusted.contains(&fingerprint) {
            Ok(())
        } else {
            // Unknown identity: reject before any application data
            // (invariant 2). The session layer logs the fingerprint from
            // its side; rustls errors carry no custom payload.
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

/// Client-side verifier: authenticates the *server* by pinned SPKI.
#[derive(Debug)]
struct PinnedServerVerifier(PinnedPeerCheck);

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // server_name is deliberately ignored: names carry no trust
        // semantics in this system, only the pinned key does (ADR 0003).
        self.0.check(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is never negotiated (TLS 1.3-only configs below); a
        // 1.2 signature reaching us is a protocol violation.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Identity keys are Ed25519 (ADR 0003); nothing else is accepted.
        vec![SignatureScheme::ED25519]
    }
}

/// Server-side verifier: authenticates the *client* by pinned SPKI.
/// Client certificates are mandatory — mutual authentication is not
/// optional (FR-2.1).
#[derive(Debug)]
struct PinnedClientVerifier(PinnedPeerCheck);

impl ClientCertVerifier for PinnedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // No CAs, no hints: peers always present their self-signed cert.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.0.check(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Key-exchange groups, in preference order (ADR 0026).
///
/// X25519MLKEM768 first: a post-quantum hybrid, so traffic recorded today
/// stays confidential against a future quantum computer ("harvest now,
/// decrypt later") for as long as *either* X25519 or ML-KEM-768 holds.
/// X25519 second: the classical group every earlier (ring-based) Crossover
/// build offers, so a mixed-version pair still agrees on a key. Nothing
/// else — the NIST curves add no peer we talk to, only surface.
///
/// Pinned here rather than taken from the provider's default because that
/// default has changed between rustls patch releases (0.23.46 puts X25519
/// first unless a feature is on; 0.23.49 puts the hybrid first and adds
/// P-384 above X25519): the groups Crossover offers must not move with a
/// lockfile refresh.
pub(crate) const KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
    rustls::crypto::aws_lc_rs::kx_group::X25519,
];

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// Client-side TLS 1.3 configuration: present our identity, accept only a
/// server whose SPKI is pinned in `trust`.
///
/// The trust set is a **snapshot**: rebuild configurations after trust
/// changes (new connections then see the update); revoking a peer must
/// also terminate its live sessions at the session layer (FR-1.4).
///
/// # Errors
///
/// [`TlsError::Config`] if rustls rejects the configuration or credential.
pub fn client_tls_config(
    identity: &CertifiedIdentity,
    trust: &TrustStore,
) -> Result<rustls::ClientConfig, TlsError> {
    client_tls_config_with(provider(), identity, trust)
}

/// [`client_tls_config`] over an explicit provider: the seam the
/// mixed-version tests use to stand in for an older build's key-exchange
/// offer. Everything but the provider is identical.
fn client_tls_config_with(
    provider: Arc<CryptoProvider>,
    identity: &CertifiedIdentity,
    trust: &TrustStore,
) -> Result<rustls::ClientConfig, TlsError> {
    let verifier = PinnedServerVerifier(PinnedPeerCheck::from_store(trust, Arc::clone(&provider)));
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| config_error(&e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![identity.certificate().clone()], identity.private_key())
        .map_err(|e| config_error(&e))
}

/// Server-side TLS 1.3 configuration: present our identity, require and
/// accept only a client whose SPKI is pinned in `trust`.
///
/// Same snapshot semantics as [`client_tls_config`].
///
/// # Errors
///
/// [`TlsError::Config`] if rustls rejects the configuration or credential.
pub fn server_tls_config(
    identity: &CertifiedIdentity,
    trust: &TrustStore,
) -> Result<rustls::ServerConfig, TlsError> {
    server_tls_config_with(provider(), identity, trust)
}

/// [`server_tls_config`] over an explicit provider (see
/// [`client_tls_config_with`]).
fn server_tls_config_with(
    provider: Arc<CryptoProvider>,
    identity: &CertifiedIdentity,
    trust: &TrustStore,
) -> Result<rustls::ServerConfig, TlsError> {
    let verifier = PinnedClientVerifier(PinnedPeerCheck::from_store(trust, Arc::clone(&provider)));
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| config_error(&e))?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![identity.certificate().clone()], identity.private_key())
        .map_err(|e| config_error(&e))
}

fn config_error(e: &rustls::Error) -> TlsError {
    TlsError::Config {
        reason: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use rustls::pki_types::CertificateDer;
    use x509_parser::prelude::{FromDer, X509Certificate};

    use super::{CertifiedIdentity, TlsError, certificate_spki_fingerprint};
    use crate::identity::DeviceIdentity;

    #[test]
    fn certificate_carries_the_identity_key_exactly() {
        let identity = DeviceIdentity::generate("machine").unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();

        // The container did not change the key: cert SPKI == identity SPKI.
        assert_eq!(
            certified.fingerprint(),
            identity.spki_fingerprint().unwrap()
        );
        assert_eq!(
            certificate_spki_fingerprint(certified.certificate()).unwrap(),
            identity.spki_fingerprint().unwrap()
        );
    }

    #[test]
    fn regeneration_changes_certificate_but_never_fingerprint() {
        let identity = DeviceIdentity::generate("machine").unwrap();
        let first = CertifiedIdentity::from_identity(&identity).unwrap();
        let second = CertifiedIdentity::from_identity(&identity).unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
    }

    #[test]
    fn distinct_identities_produce_distinct_cert_fingerprints() {
        let a = CertifiedIdentity::from_identity(&DeviceIdentity::generate("a").unwrap()).unwrap();
        let b = CertifiedIdentity::from_identity(&DeviceIdentity::generate("b").unwrap()).unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn garbage_and_truncated_certificates_fail_closed() {
        let garbage = CertificateDer::from(vec![0xFF; 64]);
        assert!(matches!(
            certificate_spki_fingerprint(&garbage),
            Err(TlsError::InvalidPeerCertificate { .. })
        ));

        let identity = DeviceIdentity::generate("machine").unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();
        let full = certified.certificate().as_ref();
        let truncated = CertificateDer::from(full[..full.len() / 2].to_vec());
        assert!(matches!(
            certificate_spki_fingerprint(&truncated),
            Err(TlsError::InvalidPeerCertificate { .. })
        ));

        // Trailing bytes are rejected too.
        let mut padded = full.to_vec();
        padded.push(0x00);
        assert!(matches!(
            certificate_spki_fingerprint(&CertificateDer::from(padded)),
            Err(TlsError::InvalidPeerCertificate { .. })
        ));
    }

    #[test]
    fn debug_output_redacts_the_private_key() {
        let identity = DeviceIdentity::generate("machine").unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();
        let debug = format!("{certified:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("PrivatePkcs8KeyDer"));
    }

    /// The certificate path, pinned to values computed on the last ring
    /// build (0.4.1's code, before ADR 0026). Peers pin the SPKI of the
    /// certificate a machine *presents*, and rcgen now builds that
    /// certificate on aws-lc-rs instead of ring: if the provider swap
    /// changed a single byte of it, every existing pairing would break on
    /// upgrade. These constants make "no re-pairing needed" a test result.
    #[test]
    fn presented_certificate_key_is_unchanged_from_the_ring_build() {
        let identity = crate::identity::fixture_identity();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();

        assert_eq!(
            certified.fingerprint().to_string(),
            "9a82517f9af19416d98fdbcf193726b3a95c0b6fec1d51884bf3e1b739ba2ef4",
            "certificate SPKI changed: every existing pairing would break"
        );
        assert_eq!(
            certificate_spki_fingerprint(certified.certificate())
                .unwrap()
                .to_string(),
            "9a82517f9af19416d98fdbcf193726b3a95c0b6fec1d51884bf3e1b739ba2ef4"
        );

        let (_, parsed) = X509Certificate::from_der(certified.certificate().as_ref()).unwrap();
        let public_key = parsed
            .tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .iter()
            .fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").unwrap();
                hex
            });
        assert_eq!(
            public_key,
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
        );
    }
}

/// Full in-memory TLS handshakes: both rustls endpoints driven over byte
/// buffers — real handshakes, no sockets (docs/ARCHITECTURE.md §3: the
/// security layer is testable without I/O).
#[cfg(test)]
mod handshake_tests {
    use std::sync::Arc;

    use rustls::ServerConnection;
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    use rustls::crypto::{CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ServerConfig};

    use super::{
        CertifiedIdentity, certificate_spki_fingerprint, client_tls_config, client_tls_config_with,
        server_tls_config, server_tls_config_with,
    };
    use crate::identity::DeviceIdentity;
    use crate::trust::{TrustStore, TrustedPeer};

    struct Endpoint {
        identity: DeviceIdentity,
        certified: CertifiedIdentity,
        trust: TrustStore,
    }

    fn endpoint(name: &str) -> Endpoint {
        let identity = DeviceIdentity::generate(name).unwrap();
        let certified = CertifiedIdentity::from_identity(&identity).unwrap();
        Endpoint {
            identity,
            certified,
            trust: TrustStore::new(),
        }
    }

    fn trust(who: &mut Endpoint, whom: &Endpoint) {
        who.trust
            .add_peer(
                TrustedPeer::new(
                    whom.identity.device_id(),
                    whom.identity.device_name(),
                    whom.certified.fingerprint(),
                )
                .unwrap(),
            )
            .unwrap();
    }

    /// Drive both connections to handshake completion (or failure) by
    /// shuttling TLS bytes through in-memory buffers.
    fn handshake(
        client_ep: &Endpoint,
        server_ep: &Endpoint,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        handshake_configs(
            client_tls_config(&client_ep.certified, &client_ep.trust).unwrap(),
            server_tls_config(&server_ep.certified, &server_ep.trust).unwrap(),
        )
    }

    /// What a ring-based Crossover build (0.4.1 and earlier) puts on the
    /// wire, rebuilt on this build's backend: rustls' ring provider offers
    /// exactly X25519, P-256 and P-384, in that order, with the three
    /// TLS 1.3 suites — and no post-quantum group at all. Only the offer
    /// matters to the peer; which library computes the shared secret does
    /// not cross the wire (ADR 0026, mixed-version compatibility).
    fn ring_era_provider() -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            cipher_suites: vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_AES_128_GCM_SHA256,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            ..default_provider()
        })
    }

    fn handshake_configs(
        client_config: ClientConfig,
        server_config: ServerConfig,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let client_config = Arc::new(client_config);
        let server_config = Arc::new(server_config);

        // The name is required by the API but carries no trust semantics
        // (pinned SPKI only); any placeholder works.
        let name = ServerName::try_from("crossover.invalid").unwrap();
        let mut client = ClientConnection::new(client_config, name)?;
        let mut server = ServerConnection::new(server_config)?;

        // Bounded loop: a full TLS 1.3 handshake takes a handful of
        // flights; 32 rounds of no progress means a logic error.
        for _ in 0..32 {
            while client.wants_write() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                let mut cursor = &buf[..];
                while !cursor.is_empty() {
                    server.read_tls(&mut cursor).unwrap();
                }
                server.process_new_packets()?;
            }
            while server.wants_write() {
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                let mut cursor = &buf[..];
                while !cursor.is_empty() {
                    client.read_tls(&mut cursor).unwrap();
                }
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server));
            }
        }
        panic!("handshake made no progress");
    }

    #[test]
    fn mutually_trusted_peers_complete_a_tls13_handshake() {
        let mut a = endpoint("machine-a");
        let mut b = endpoint("machine-b");
        trust(&mut a, &b);
        trust(&mut b, &a);

        let (client, server) = handshake(&a, &b).unwrap();

        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );

        // Each side can name the peer it actually authenticated, by
        // fingerprint — what the session layer will log and authorize on.
        let server_seen = server.peer_certificates().unwrap();
        assert_eq!(
            certificate_spki_fingerprint(&server_seen[0]).unwrap(),
            a.certified.fingerprint()
        );
        let client_seen = client.peer_certificates().unwrap();
        assert_eq!(
            certificate_spki_fingerprint(&client_seen[0]).unwrap(),
            b.certified.fingerprint()
        );
    }

    #[test]
    fn server_rejects_a_client_it_does_not_trust() {
        let mut a = endpoint("intruder-client");
        let b = endpoint("server");
        // Client trusts the server, but the server has never paired with
        // this client: threat T1 — reachability is not authorization.
        trust(&mut a, &b);

        assert!(handshake(&a, &b).is_err());
    }

    #[test]
    fn client_rejects_a_server_it_does_not_trust() {
        let a = endpoint("client");
        let mut b = endpoint("impostor-server");
        // Server would accept the client, but the client has never paired
        // with this server: threat T2's post-pairing analogue.
        trust(&mut b, &a);

        assert!(handshake(&a, &b).is_err());
    }

    #[test]
    fn mutual_strangers_cannot_connect() {
        let a = endpoint("stranger-a");
        let b = endpoint("stranger-b");
        assert!(handshake(&a, &b).is_err());
    }

    #[test]
    fn revocation_applies_to_rebuilt_configs() {
        let mut a = endpoint("machine-a");
        let mut b = endpoint("machine-b");
        trust(&mut a, &b);
        trust(&mut b, &a);
        assert!(handshake(&a, &b).is_ok());

        // Revoke A on B, rebuild configs (the documented snapshot
        // semantics): the next handshake must fail.
        let removed = b.trust.remove_by_peer_id(a.identity.device_id());
        assert!(removed.is_some());
        assert!(handshake(&a, &b).is_err());
    }

    #[test]
    fn trust_is_pinned_to_the_key_not_the_device_id() {
        let mut a = endpoint("machine-a");
        let mut b = endpoint("machine-b");
        trust(&mut a, &b);

        // B "trusts" a record carrying A's device id but a different key's
        // fingerprint. A's real handshake must still be rejected: the
        // UUID never authorizes (ADR 0003).
        let unrelated = endpoint("unrelated");
        b.trust
            .add_peer(
                TrustedPeer::new(
                    a.identity.device_id(),
                    a.identity.device_name(),
                    unrelated.certified.fingerprint(),
                )
                .unwrap(),
            )
            .unwrap();

        assert!(handshake(&a, &b).is_err());
    }

    fn negotiated_group(
        client: &ClientConnection,
        server: &ServerConnection,
    ) -> (Option<NamedGroup>, Option<NamedGroup>) {
        (
            client
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            server
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
        )
    }

    fn mutually_trusted() -> (Endpoint, Endpoint) {
        let mut a = endpoint("machine-a");
        let mut b = endpoint("machine-b");
        trust(&mut a, &b);
        trust(&mut b, &a);
        (a, b)
    }

    #[test]
    fn two_current_peers_agree_on_the_post_quantum_hybrid() {
        let (a, b) = mutually_trusted();
        let (client, server) = handshake(&a, &b).unwrap();

        let hybrid = Some(NamedGroup::X25519MLKEM768);
        assert_eq!(negotiated_group(&client, &server), (hybrid, hybrid));
        // In the first flight: the client's opening key share was the
        // hybrid, so the server never had to ask for another one.
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    }

    #[test]
    fn current_server_falls_back_to_x25519_for_a_ring_era_client() {
        let (a, b) = mutually_trusted();
        let client_config =
            client_tls_config_with(ring_era_provider(), &a.certified, &a.trust).unwrap();
        let server_config = server_tls_config(&b.certified, &b.trust).unwrap();

        let (client, server) = handshake_configs(client_config, server_config).unwrap();

        let classical = Some(NamedGroup::X25519);
        assert_eq!(negotiated_group(&client, &server), (classical, classical));
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            certificate_spki_fingerprint(&server.peer_certificates().unwrap()[0]).unwrap(),
            a.certified.fingerprint()
        );
    }

    #[test]
    fn current_client_falls_back_to_x25519_against_a_ring_era_server() {
        let (a, b) = mutually_trusted();
        let client_config = client_tls_config(&a.certified, &a.trust).unwrap();
        let server_config =
            server_tls_config_with(ring_era_provider(), &b.certified, &b.trust).unwrap();

        let (client, server) = handshake_configs(client_config, server_config).unwrap();

        let classical = Some(NamedGroup::X25519);
        assert_eq!(negotiated_group(&client, &server), (classical, classical));
        // Still one round trip: rustls sends a bare X25519 share beside the
        // hybrid one, so a server without ML-KEM picks it up directly.
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            certificate_spki_fingerprint(&client.peer_certificates().unwrap()[0]).unwrap(),
            b.certified.fingerprint()
        );
    }

    #[test]
    fn pinning_still_rejects_a_stranger_on_the_fallback_path() {
        // The classical fallback changes only the key exchange: an
        // unpaired ring-era client is refused exactly as before. The client
        // trusts the server, so the refusal is the server's pin check, not
        // the client's.
        let mut a = endpoint("stranger");
        let mut b = endpoint("server");
        trust(&mut a, &b);
        trust(&mut b, &endpoint("someone-else"));
        let client_config =
            client_tls_config_with(ring_era_provider(), &a.certified, &a.trust).unwrap();
        let server_config = server_tls_config(&b.certified, &b.trust).unwrap();

        let err = handshake_configs(client_config, server_config).unwrap_err();
        assert!(is_unpinned_peer(&err), "unexpected error: {err:?}");
    }

    #[test]
    fn a_ring_era_server_still_rejects_a_stranger_client() {
        // The other direction: a current client that a ring-era server
        // never paired with is refused by that server's pin check.
        let mut a = endpoint("stranger");
        let mut b = endpoint("old-server");
        trust(&mut a, &b);
        trust(&mut b, &endpoint("someone-else"));
        let client_config = client_tls_config(&a.certified, &a.trust).unwrap();
        let server_config =
            server_tls_config_with(ring_era_provider(), &b.certified, &b.trust).unwrap();

        let err = handshake_configs(client_config, server_config).unwrap_err();
        assert!(is_unpinned_peer(&err), "unexpected error: {err:?}");
    }

    /// The verifiers' rejection of a certificate whose SPKI is not pinned —
    /// as opposed to a handshake that failed for some other reason.
    fn is_unpinned_peer(err: &rustls::Error) -> bool {
        matches!(
            err,
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure
            )
        )
    }

    #[test]
    fn offered_groups_are_exactly_the_hybrid_then_x25519() {
        let names: Vec<NamedGroup> = super::KX_GROUPS.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    }
}
