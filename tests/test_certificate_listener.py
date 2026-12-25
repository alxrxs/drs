"""The certificate listener over real TLS: it asks for a client certificate
without requiring one, hands a presented one to the service, and still serves a
client that presents none (the Keycloak fallback)."""
import datetime
import http.client
import socket
import ssl
import threading
import types

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from drs import http as drs_http

NOW = datetime.datetime.now(datetime.timezone.utc)
listener_ca = {}


def _cert(subject, issuer, key, sign_key, eku=None, san=None, ca=False):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - datetime.timedelta(days=1))
         .not_valid_after(NOW + datetime.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(sign_key.public_key()), critical=False))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(sign_key, hashes.SHA256())


def _write(path, cert, key=None):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + (
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()) if key else b""))
    return str(path)


class Recorder:
    def __init__(self):
        self.seen = []

    def certificate_step(self, query, peer_der):
        self.seen.append(peer_der)
        return ("page", "<html>code</html>") if peer_der else ("redirect", "https://sso.lab.test/auth")


@pytest.fixture
def listener(tmp_path):
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (x509.CertificateBuilder().subject_name(name("Lab Issuing CA")).issuer_name(name("Lab Issuing CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(NOW - datetime.timedelta(days=1)).not_valid_after(NOW + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv = _cert(name("localhost"), ca.subject, srv_key, ca_key, eku=ExtendedKeyUsageOID.SERVER_AUTH,
                san=[x509.DNSName("localhost")])
    user_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    user = _cert(name("Hello One"), ca.subject, user_key, ca_key, eku=ExtendedKeyUsageOID.CLIENT_AUTH)
    server_pem = _write(tmp_path / "srv.pem", srv, srv_key)
    config = types.SimpleNamespace(listen="127.0.0.1", certificate_port=0, tls_cert=server_pem, tls_key=server_pem,
                                   certificate_ca_file=_write(tmp_path / "ca.pem", ca))
    recorder = Recorder()
    drs_http.Handler.service = recorder
    server = drs_http.certificate_server(config)
    listener_ca.update(key=ca_key, server=server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], config.certificate_ca_file, _write(tmp_path / "user.pem", user, user_key), user, recorder
    server.shutdown()


def _get(port, ca_file, client_cert=None):
    ctx = ssl.create_default_context(cafile=ca_file)
    if client_cert:
        ctx.load_cert_chain(client_cert)
    conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
    conn.request("GET", "/adfs/drs/certificate?state=s")
    resp = conn.getresponse()
    return resp.status, resp.getheader("Location"), resp.read()


def test_a_presented_certificate_reaches_the_service(listener):
    port, ca_file, user_pem, user, recorder = listener
    status, _, body = _get(port, ca_file, user_pem)
    assert (status, body) == (200, b"<html>code</html>")
    assert recorder.seen == [user.public_bytes(serialization.Encoding.DER)]


def test_no_certificate_is_still_served_and_sent_on(listener):
    port, ca_file, _, _, recorder = listener
    status, location, _ = _get(port, ca_file)
    assert (status, location) == (302, "https://sso.lab.test/auth")
    assert recorder.seen == [None]


def test_only_the_certificate_step_is_served_there(listener):
    port, ca_file, user_pem, _, _ = listener
    ctx = ssl.create_default_context(cafile=ca_file)
    conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
    conn.request("GET", "/enrollmentserver/contract")
    assert conn.getresponse().status == 404


def test_a_client_that_never_finishes_its_handshake_blocks_nobody(listener):
    port, ca_file, _, _, _ = listener
    with socket.create_connection(("127.0.0.1", port)):
        status, _, _ = _get(port, ca_file)
    assert status == 302


def test_a_renewed_certificate_is_served_after_a_reload(listener, tmp_path):
    port, ca_file, _, _, _ = listener
    def served():
        with socket.create_connection(("127.0.0.1", port)) as raw, \
                ssl.create_default_context(cafile=ca_file).wrap_socket(raw, server_hostname="localhost") as tls:
            return tls.getpeercert(binary_form=True)
    before = served()
    pem = tmp_path / "srv.pem"
    ca_key = listener_ca["key"]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    _write(pem, _cert(name("localhost"), name("Lab Issuing CA"), key, ca_key, eku=ExtendedKeyUsageOID.SERVER_AUTH,
                      san=[x509.DNSName("localhost")]), key)
    assert served() == before
    listener_ca["server"].reload_certificate()
    assert served() != before


def test_the_ipv6_wildcard_serves_both_families(tmp_path, listener):
    """The example configuration's listen = "::"."""
    _, ca_file, _, _, _ = listener
    pem = str(tmp_path / "srv.pem")
    server = drs_http.Server(("::", 0), drs_http.CertificateHandler, types.SimpleNamespace(tls_cert=pem, tls_key=pem))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for address in ("127.0.0.1", "::1"):
            with socket.create_connection((address, server.server_address[1]), timeout=5) as raw, \
                    ssl.create_default_context(cafile=ca_file).wrap_socket(raw, server_hostname="localhost") as tls:
                assert tls.version()
    finally:
        server.shutdown()
