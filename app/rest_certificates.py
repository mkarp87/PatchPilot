"""Local certificate issuance and RouterOS PKCS#12 import."""
import ipaddress
import secrets
import ssl
import threading
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from . import db, security

_lock = threading.Lock()


def issue(address, mode):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, address)])
    try:
        san = x509.IPAddress(ipaddress.ip_address(address))
    except ValueError:
        san = x509.DNSName(address.encode('idna').decode('ascii'))
    ca = None
    signer = key
    issuer = name
    if mode == 'ca':
        with _lock:
            saved = db.get_setting('mt_rest_ca')
            if not saved:
                ck = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'PatchPilot REST CA')])
                ca = (x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(ck.public_key())
                      .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
                      .not_valid_after(now+timedelta(days=3650)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                      .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                      .sign(ck, hashes.SHA256()))
                saved = {'cert': ca.public_bytes(serialization.Encoding.PEM).decode(),
                         'key': security.encrypt(ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())}
                db.set_setting('mt_rest_ca', saved)
            ca = x509.load_pem_x509_certificate(saved['cert'].encode())
            signer = serialization.load_pem_private_key(security.decrypt(saved['key']).encode(), None)
            issuer = ca.subject
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=365)).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectAlternativeName([san]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
            .sign(signer, hashes.SHA256()))
    return key, cert, ca


def install(dev, ssh, mode):
    key, cert, ca = issue(dev['address'], mode)
    name = 'pp-rest-' + secrets.token_hex(8)
    password = secrets.token_hex(24)
    filename = name + '.p12'
    payload = pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [ca] if ca else None,
                                                   serialization.BestAvailableEncryption(password.encode()))
    try:
        with ssh.client.open_sftp() as sftp:
            try:
                with sftp.open(filename, 'wb') as f:
                    f.write(payload)
                ssh.run(f'/certificate import file-name="{filename}" passphrase="{password}" trusted=no', timeout=120)
            finally:
                try:
                    sftp.remove(filename)
                except OSError:
                    pass
    except Exception:
        raise RuntimeError('certificate upload/import failed; inspect router certificate store') from None
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    rows = ssh.protocol_rows('/certificate', ['name', 'fingerprint'])
    matches = [r for r in rows if r['fingerprint'].replace(':', '').lower() == fingerprint]
    if len(matches) != 1:
        raise RuntimeError('imported certificate could not be uniquely identified')
    return matches[0]['name'], (ca or cert).public_bytes(serialization.Encoding.PEM).decode()


def tls_context(dev):
    if not dev.get('verify_tls'):
        return False
    context = ssl.create_default_context()
    if dev.get('rest_trust_pem'):
        context.load_verify_locations(cadata=dev['rest_trust_pem'])
    return context
