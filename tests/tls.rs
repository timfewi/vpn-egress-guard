use rustls::{
    CertificateError, ClientConnection, Connection, Error, RootCertStore, ServerConfig,
    ServerConnection, pki_types::PrivatePkcs8KeyDer,
};
use std::sync::Arc;
use vpn_egress_guard::provider::tls;

const HOST: &str = "probe.test";

fn pump(from: &mut Connection, to: &mut Connection) -> Result<(), Error> {
    while from.wants_write() {
        let mut bytes = Vec::new();
        assert!(from.write_tls(&mut bytes).unwrap() > 0);
        let mut input = bytes.as_slice();
        while !input.is_empty() {
            assert!(to.read_tls(&mut input).unwrap() > 0);
            to.process_new_packets()?;
        }
    }
    Ok(())
}

fn handshake(host: &'static str, trust_test_cert: bool) -> Result<(), Error> {
    let pair = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let cert = pair.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
    // rcgen uses Ring for the fixture. Use an explicit supported provider on
    // both endpoints even when the dependency graph contains two providers.
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .unwrap();
    let client = if trust_test_cert {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        tls::client_builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        tls::production_config()
    };
    let mut c = Connection::Client(
        ClientConnection::new(Arc::new(client), host.try_into().unwrap()).unwrap(),
    );
    let mut s = Connection::Server(ServerConnection::new(Arc::new(server)).unwrap());
    for _ in 0..8 {
        pump(&mut c, &mut s).unwrap();
        pump(&mut s, &mut c)?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    panic!("TLS handshake stalled")
}

#[test]
fn trusted_name_connects() {
    handshake(HOST, true).unwrap();
}

#[test]
fn wrong_name_fails() {
    assert!(matches!(
        handshake("other.test", true),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ))
    ));
}

#[test]
fn production_rejects_test_issuer() {
    assert!(matches!(
        handshake(HOST, false),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    ));
}
