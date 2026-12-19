"""The certificate second factor's checks, against a throwaway CA, its CRLs and
user certificates shaped like AD CS's (UPN in the subject alternative name)."""
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from drs.clientcert import UPN_OID, CertificateFactor

CRL_URL = "http://pki.lab.test/Lab-CA.crl"
DELTA_URL = "http://pki.lab.test/Lab-CA+.crl"
NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _upn(value):
    raw = value.encode()
    return x509.OtherName(UPN_OID, bytes([0x0C, len(raw)]) + raw)


class CA:
    def __init__(self, name="Lab Issuing CA"):
        self.key = _key()
        self.cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(_name(name))
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(NOW - DAY).not_valid_after(NOW + 30 * DAY)
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .sign(self.key, hashes.SHA256()))
        self.revoked = []

    def user(self, upn="hello1@lab.test", eku=ExtendedKeyUsageOID.CLIENT_AUTH, before=NOW - DAY, after=NOW + DAY,
             cdp=CRL_URL, delta=None):
        b = (x509.CertificateBuilder().subject_name(_name("Hello One")).issuer_name(self.cert.subject)
             .public_key(_key().public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(before).not_valid_after(after)
             .add_extension(x509.SubjectAlternativeName([_upn(upn)]), critical=False))
        if eku is not None:
            b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        if cdp:
            b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier(cdp)], None, None, None)]), critical=False)
        if delta:
            b = b.add_extension(x509.FreshestCRL([x509.DistributionPoint(
                [x509.UniformResourceIdentifier(delta)], None, None, None)]), critical=False)
        return b.sign(self.key, hashes.SHA256())

    def crl(self, revoked=(), next_update=NOW + DAY, key=None):
        b = (x509.CertificateRevocationListBuilder().issuer_name(self.cert.subject)
             .last_update(NOW - DAY).next_update(next_update))
        for serial in revoked:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial)
                                          .revocation_date(NOW - DAY).build())
        return b.sign(key or self.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.fixture
def ca(tmp_path):
    return CA()


def factor(tmp_path, ca, served):
    bundle = tmp_path / "ca.pem"
    bundle.write_bytes(ca.cert.public_bytes(serialization.Encoding.PEM))
    calls = []

    def fetch(url):
        calls.append(url)
        if url not in served:
            raise OSError("unreachable")
        return served[url]
    f = CertificateFactor(str(bundle), fetch=fetch)
    f.calls = calls
    return f


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def test_a_valid_certificate_for_the_user_passes(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    assert f.check(der(ca.user()), "Hello1@LAB.test") == (True, "")


def test_another_users_certificate_is_refused(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    assert f.check(der(ca.user(upn="hello2@lab.test")), "hello1@lab.test") == (False, "names another user")


def test_a_revoked_certificate_is_refused(tmp_path, ca):
    cert = ca.user()
    f = factor(tmp_path, ca, {CRL_URL: ca.crl(revoked=[cert.serial_number])})
    assert f.check(der(cert), "hello1@lab.test") == (False, "revoked")


def test_revocation_in_the_delta_crl_counts(tmp_path, ca):
    cert = ca.user(delta=DELTA_URL)
    f = factor(tmp_path, ca, {CRL_URL: ca.crl(), DELTA_URL: ca.crl(revoked=[cert.serial_number])})
    assert f.check(der(cert), "hello1@lab.test") == (False, "revoked")


def test_an_unreachable_crl_is_a_refusal_not_a_pass(tmp_path, ca):
    f = factor(tmp_path, ca, {})
    ok, reason = f.check(der(ca.user()), "hello1@lab.test")
    assert not ok and reason.startswith("revocation unknown")


def test_a_crl_signed_by_another_key_is_ignored(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl(key=_key())})
    ok, reason = f.check(der(ca.user()), "hello1@lab.test")
    assert not ok and reason.startswith("revocation unknown")


def test_an_expired_crl_is_ignored(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl(next_update=NOW - datetime.timedelta(minutes=1))})
    assert not f.check(der(ca.user()), "hello1@lab.test")[0]


def test_a_certificate_from_another_ca_is_refused(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    assert f.check(der(CA("Other CA").user()), "hello1@lab.test") == (False, "not issued by a configured CA")


def test_a_forged_certificate_naming_the_ca_is_refused(tmp_path, ca):
    forger = CA(ca.cert.subject.rfc4514_string().split("=", 1)[1])
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    assert f.check(der(forger.user()), "hello1@lab.test") == (False, "bad signature")


def test_an_expired_certificate_is_refused(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    cert = ca.user(before=NOW - 3 * DAY, after=NOW - DAY)
    assert f.check(der(cert), "hello1@lab.test") == (False, "outside its validity")


def test_a_certificate_not_for_client_authentication_is_refused(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    cert = ca.user(eku=ExtendedKeyUsageOID.SERVER_AUTH)
    assert f.check(der(cert), "hello1@lab.test") == (False, "not for client authentication")


def test_a_certificate_without_an_http_crl_point_is_refused(tmp_path, ca):
    f = factor(tmp_path, ca, {})
    assert f.check(der(ca.user(cdp=None)), "hello1@lab.test") == (False, "no HTTP CRL distribution point")


def test_the_crl_is_fetched_once_until_its_next_update(tmp_path, ca):
    f = factor(tmp_path, ca, {CRL_URL: ca.crl()})
    for _ in range(3):
        assert f.check(der(ca.user()), "hello1@lab.test")[0]
    assert f.calls == [CRL_URL]
