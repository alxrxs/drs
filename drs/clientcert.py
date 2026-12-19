"""The certificate second factor: a user certificate from the domain's own CA,
presented to drs's certificate listener, stands in for Keycloak.

A certificate is accepted only when every check passes: issued by a CA in the
configured bundle, within its validity, for client authentication, naming the
enrolling user in its UPN (the subject alternative name AD CS puts in user
certificates), and not revoked according to the CA's own CRLs (base and delta),
fetched over HTTP from the certificate's distribution points. Anything else,
an unreachable CRL included, is a refusal with a reason, and the caller falls
back to Keycloak: a missing or unusable certificate never ends the enrolment.
"""
import datetime
import threading
import urllib.request

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

UPN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3")
CRL_TIMEOUT = 5


def _fetch(url):
    with urllib.request.urlopen(url, timeout=CRL_TIMEOUT) as resp:  # noqa: S310 (http CDPs only)
        return resp.read()


def _utf8_string(der):
    """The UTF8String inside a UPN otherName (DER: tag 0x0c, length, value)."""
    if len(der) < 2 or der[0] != 0x0C:
        return None
    length, pos = der[1], 2
    if length & 0x80:
        n = length & 0x7F
        length, pos = int.from_bytes(der[2:2 + n], "big"), 2 + n
    return der[pos:pos + length].decode("utf-8", "replace")


def upns(cert):
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return []
    return [u for o in san.get_values_for_type(x509.OtherName) if o.type_id == UPN_OID
            for u in [_utf8_string(o.value)] if u]


def _http_points(cert, oid):
    try:
        ext = cert.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return []
    return [n.value for point in ext for n in (point.full_name or [])
            if isinstance(n, x509.UniformResourceIdentifier) and n.value.lower().startswith(("http://", "https://"))]


class CertificateFactor:
    def __init__(self, ca_file, fetch=_fetch):
        with open(ca_file, "rb") as f:
            self.cas = x509.load_pem_x509_certificates(f.read())
        self.fetch = fetch
        self._crls = {}  # url -> CRL, kept until its nextUpdate
        self._lock = threading.Lock()

    def check(self, der, upn):
        """(True, "") for a certificate that proves `upn`, else (False, reason)."""
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            return False, "not a certificate"
        issuer = next((ca for ca in self.cas if ca.subject == cert.issuer), None)
        if issuer is None:
            return False, "not issued by a configured CA"
        try:
            cert.verify_directly_issued_by(issuer)
        except (InvalidSignature, ValueError, TypeError):
            return False, "bad signature"
        now = datetime.datetime.now(datetime.timezone.utc)
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            return False, "outside its validity"
        try:
            ekus = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        except x509.ExtensionNotFound:
            ekus = []
        if ExtendedKeyUsageOID.CLIENT_AUTH not in ekus:
            return False, "not for client authentication"
        if upn.lower() not in (u.lower() for u in upns(cert)):
            return False, "names another user"
        return self._not_revoked(cert, issuer, now)

    def _not_revoked(self, cert, issuer, now):
        base = _http_points(cert, ExtensionOID.CRL_DISTRIBUTION_POINTS)
        if not base:
            return False, "no HTTP CRL distribution point"
        crl = self._crl(base, issuer, now)
        if crl is None:
            return False, "revocation unknown (CRL unreachable or invalid)"
        lists = [crl]
        delta = _http_points(crl, ExtensionOID.FRESHEST_CRL) or _http_points(cert, ExtensionOID.FRESHEST_CRL)
        if delta:
            d = self._crl(delta, issuer, now)
            if d is None:
                return False, "revocation unknown (delta CRL unreachable or invalid)"
            lists.append(d)
        if any(c.get_revoked_certificate_by_serial_number(cert.serial_number) for c in lists):
            return False, "revoked"
        return True, ""

    def _crl(self, urls, issuer, now):
        for url in urls:
            with self._lock:
                cached = self._crls.get(url)
            if cached is not None and (cached.next_update_utc is None or now < cached.next_update_utc):
                return cached
            try:
                data = self.fetch(url)
                crl = (x509.load_pem_x509_crl(data) if data.lstrip().startswith(b"-----")
                       else x509.load_der_x509_crl(data))
            except Exception:  # unreachable or unparsable: try the next point
                continue
            if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
                continue
            if crl.next_update_utc is not None and now >= crl.next_update_utc:
                continue
            with self._lock:
                self._crls[url] = crl
            return crl
        return None
