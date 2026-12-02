"""Local certificate issuance and RouterOS PKCS#12 import."""
import ipaddress
import re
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
                      .add_extension(x509.SubjectKeyIdentifier.from_public_key(ck.public_key()), False)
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
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
            .sign(signer, hashes.SHA256()))
    return key, cert, ca


class CertificateProvisionError(RuntimeError):
    """Safe diagnostic: never includes private keys, passphrases or command text."""


def lookup_imported_certificate(ssh, fingerprint):
    if not re.fullmatch(r'[0-9a-f]{64}', fingerprint):
        raise CertificateProvisionError('invalid certificate fingerprint')
    output = ssh.run(
        f':put ("PPCERT|" . [/certificate get [find where fingerprint="{fingerprint}"] name])'
    )
    names = [line.strip().split('|', 1)[1] for line in output.splitlines()
             if line.strip().startswith('PPCERT|')]
    if len(names) != 1 or not re.fullmatch(r'pp-rest-[0-9a-f]{16}(?:\.p12)?(?:_[0-9]+)?', names[0]):
        raise CertificateProvisionError('certificate fingerprint lookup: missing or unexpected imported certificate name')
    return names[0]



_MANAGED = re.compile(r'pp-rest-[0-9a-f]{16}(?:\.p12)?(?:_[0-9]+)?')


def _quote(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$') + '"'


def _tagged(output, tag):
    return [line.strip().split('|', 1)[1] for line in output.splitlines() if line.strip().startswith(tag + '|')]


def resolve_name(ssh, reference):
    """Resolve RouterOS item IDs without depending on textual array formatting."""
    if not reference.startswith('*'):
        return reference
    if not re.fullmatch(r'\*[0-9a-fA-F]+', reference):
        raise CertificateProvisionError('could not resolve assigned certificate ID; no replacement issued')
    def valid_name(value):
        return bool(value and not value.startswith(('*', 'failure:', 'invalid', 'input does not match', 'bad command'))
                    and not any(ord(c) < 32 or c == '|' for c in value))
    # Query the exact item through the typed find result, not :put of an ID array.
    script = (':foreach i in=[/certificate find] do={:if ([:tostr $i] = ' + _quote(reference.upper())
              + ') do={:put ("PPNAME|" . [/certificate get $i name])}}; :put "PPDONE";')
    try:
        output = ssh.run(script)
        values = _tagged(output, 'PPNAME')
        if 'PPDONE' in output.split() and len(values) == 1 and valid_name(values[0]):
            return values[0]
    except Exception:
        pass
    # Older versions may support direct ID get but serialize find arrays differently.
    try:
        output = ssh.run(':put [/certificate get ' + reference + ' name]')
        values = [line.strip() for line in output.splitlines() if line.strip()]
        if len(values) == 1 and valid_name(values[0]):
            result = ssh.run(':put [/certificate find where name=' + _quote(values[0]) + ']')
            ids = re.fullmatch(r'\s*(\*[0-9a-fA-F]+)\s*;?\s*', result)
            if ids and ids.group(1).lower() == reference.lower():
                return values[0]
    except Exception:
        pass
    raise CertificateProvisionError('could not resolve assigned certificate ID; no replacement issued')


def export_public(ssh, name):
    """Export only public material, compare with RouterOS's fingerprint over SSH."""
    filename = 'pp-public-' + secrets.token_hex(8)
    selector = '[find where name=' + _quote(name) + ']'
    values = _tagged(ssh.run(':put ("PPFP|" . [/certificate get ' + selector + ' fingerprint])'), 'PPFP')
    if len(values) != 1 or not re.fullmatch(r'[0-9a-fA-F]{64}', values[0]):
        raise CertificateProvisionError('could not verify existing certificate fingerprint')
    try:
        with ssh.client.open_sftp() as sftp:
            try:
                ssh.run('/certificate export-certificate ' + selector + ' type=pem file-name=' + _quote(filename))
                with sftp.open(filename + '.crt', 'rb') as f:
                    data = f.read(65537)
                if len(data) > 65536:
                    raise CertificateProvisionError('public certificate export too large')
                cert = x509.load_pem_x509_certificate(data)
            finally:
                try:
                    sftp.remove(filename + '.crt')
                except OSError:
                    pass
    except CertificateProvisionError:
        raise
    except Exception:
        raise CertificateProvisionError('existing public certificate export failed; no replacement issued') from None
    if cert.fingerprint(hashes.SHA256()).hex() != values[0].lower():
        raise CertificateProvisionError('exported certificate fingerprint mismatch')
    return cert


def suitable_trust(cert, address, mode, allow_expired=False):
    """Return the appropriate trust anchor, or None for an unsuitable certificate."""
    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or (not allow_expired and now >= cert.not_valid_after_utc):
        return None
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        try:
            matches = ipaddress.ip_address(address) in san.get_values_for_type(x509.IPAddress)
        except ValueError:
            matches = address.encode('idna').decode('ascii').lower() in [v.lower() for v in san.get_values_for_type(x509.DNSName)]
        if not matches or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return None
        if ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            return None
        if mode == 'self':
            anchor = cert
        elif mode == 'ca':
            saved = db.get_setting('mt_rest_ca')
            if not saved:
                return None
            anchor = x509.load_pem_x509_certificate(saved['cert'].encode())
            if not anchor.not_valid_before_utc <= now < anchor.not_valid_after_utc:
                return None
        else:
            return None
        cert.verify_directly_issued_by(anchor)
        return anchor.public_bytes(serialization.Encoding.PEM).decode()
    except Exception:
        return None


def find_reusable(dev, ssh, mode, assigned=''):
    """Preserve assigned certificates; recover orphaned managed certificates before issuing.

    An export/query error stops issuance. No certificate is automatically deleted.
    """
    assigned = resolve_name(ssh, assigned) if assigned else ''
    if mode == 'manual':
        return (assigned, dev.get('rest_trust_pem')) if assigned else (None, None)
    if assigned:
        if not _MANAGED.fullmatch(assigned):
            # Do not silently trust or replace an administrator's certificate.
            return assigned, dev.get('rest_trust_pem')
        cert = export_public(ssh, assigned)
        pem = suitable_trust(cert, dev['address'], mode)
        if not pem:
            raise CertificateProvisionError('assigned managed certificate unsuitable for selected mode; review certificate before replacement')
        return assigned, pem
    output = ssh.run(':foreach i in=[/certificate find] do={:put ("PPNAME|" . [/certificate get $i name])}; :put "PPDONE";')
    if 'PPDONE' not in output.split():
        raise CertificateProvisionError('certificate inventory did not complete; no certificate issued')
    names = sorted(set(n for n in _tagged(output, 'PPNAME') if _MANAGED.fullmatch(n)))
    candidates = []
    for name in names:
        cert = export_public(ssh, name)
        pem = suitable_trust(cert, dev['address'], mode)
        if pem:
            candidates.append((cert.not_valid_after_utc, name, pem))
    if candidates:
        _, name, pem = max(candidates)
        return name, pem
    return None, None

def renewal_candidate(dev, ssh, mode, assigned):
    """Only renew our own verified leaf, and reuse a valid replacement after failed attempts."""
    if mode not in ('self', 'ca') or not _MANAGED.fullmatch(assigned):
        raise CertificateProvisionError('renewal requires a PatchPilot-managed assigned certificate')
    old = export_public(ssh, assigned)
    if not suitable_trust(old, dev['address'], mode, allow_expired=True):
        raise CertificateProvisionError('assigned certificate identity or issuer is not valid for renewal')
    cutoff = datetime.now(timezone.utc) + timedelta(days=30)
    if old.not_valid_after_utc > cutoff:
        return assigned, suitable_trust(old, dev['address'], mode)
    output = ssh.run(':foreach i in=[/certificate find] do={:put ("PPNAME|" . [/certificate get $i name])}; :put "PPDONE";')
    if 'PPDONE' not in output.split():
        raise CertificateProvisionError('certificate inventory did not complete; renewal refused')
    candidates = []
    for name in sorted(set(_tagged(output, 'PPNAME'))):
        if name == assigned or not _MANAGED.fullmatch(name):
            continue
        cert = export_public(ssh, name)
        pem = suitable_trust(cert, dev['address'], mode)
        if pem and cert.not_valid_after_utc > cutoff:
            candidates.append((cert.not_valid_after_utc, name, pem))
    if candidates:
        _, name, pem = max(candidates)
        return name, pem
    return None, None


def managed_inventory(ssh):
    """Read-only inventory. Unassigned does not imply unused by other services."""
    output = ssh.run(':foreach i in=[/certificate find] do={:put ("PPNAME|" . [/certificate get $i name])}; :put "PPDONE";')
    if 'PPDONE' not in output.split():
        raise CertificateProvisionError('certificate inventory did not complete')
    names = sorted(set(n for n in _tagged(output, 'PPNAME') if _MANAGED.fullmatch(n)))
    if len(names) > 100:
        raise CertificateProvisionError('too many managed certificates for one review')
    return [(name, export_public(ssh, name)) for name in names]


def install(dev, ssh, mode):
    stage = 'certificate generation'
    try:
        key, cert, ca = issue(dev['address'], mode)
        name = 'pp-rest-' + secrets.token_hex(8)
        password = secrets.token_hex(24)
        filename = name + '.p12'
        stage = 'PKCS#12 serialization'
        payload = pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [ca] if ca else None,
                                                       serialization.BestAvailableEncryption(password.encode()))
        stage = 'SFTP connection'
        with ssh.client.open_sftp() as sftp:
            try:
                stage = 'SFTP upload'
                with sftp.open(filename, 'wb') as f:
                    f.write(payload)
                stage = 'RouterOS certificate import'
                # Durable issuance guard: an interrupted/ambiguous import must never cause blind reissuance.
                if dev.get('id'):
                    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                    db.update('mikrotik_devices', dev['id'], rest_pending_cert=fingerprint)
                    dev['rest_pending_cert'] = fingerprint
                output = ssh.run(f'/certificate import file-name="{filename}" passphrase="{password}" trusted=no', timeout=120)
                counters = {k: int(v) for k, v in re.findall(r'(certificates-imported|private-keys-imported|decryption-failures|keys-with-no-certificate):\s*(\d+)', output)}
                if (counters.get('decryption-failures', 0) or counters.get('keys-with-no-certificate', 0)
                        or counters.get('private-keys-imported') == 0 or counters.get('certificates-imported') == 0):
                    raise CertificateProvisionError('RouterOS import counters: ' + ', '.join(f'{k}={v}' for k, v in counters.items()))
            finally:
                try:
                    sftp.remove(filename)
                except OSError:
                    pass
        stage = 'certificate fingerprint lookup'
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        name = lookup_imported_certificate(ssh, fingerprint)
        return name, (ca or cert).public_bytes(serialization.Encoding.PEM).decode()
    except CertificateProvisionError:
        raise
    except Exception as exc:
        # Never log the raw SSH command or exception: it can contain a passphrase.
        detail = str(exc).lower()
        hints = ('permission denied', 'not enough permissions', 'no such file', 'no space left', 'connection refused', 'timed out', 'timeout', 'syntax error', 'expected end of command', 'failure:')
        hint = next((h for h in hints if h in detail), '')
        raise CertificateProvisionError(f'{stage}: {type(exc).__name__}' + (f' ({hint})' if hint else '')) from None


def tls_context(dev):
    if not dev.get('verify_tls'):
        return False
    if dev.get('rest_trust_pem'):
        # Scope trust to this router's recovered leaf or managed CA, not the whole OS trust store.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=dev['rest_trust_pem'])
        return context
    return ssl.create_default_context()


def peer_expiry(response):
    """Read the actual leaf certificate from an already verified HTTPS response."""
    try:
        stream = response.extensions.get('network_stream')
        ssl_obj = stream.get_extra_info('ssl_object') if stream else None
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        if der:
            return x509.load_der_x509_certificate(der).not_valid_after_utc.isoformat()
    except Exception:
        pass
    return None
