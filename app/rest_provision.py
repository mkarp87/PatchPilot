"""Restricted HTTPS service repair and optional certificate issuance."""
import ipaddress
from . import rest_certificates

def quote(value):
    return chr(34) + str(value).replace(chr(92), chr(92)*2).replace(chr(34), chr(92)+chr(34)).replace(chr(36), chr(92)+chr(36)) + chr(34)


def repair(dev, ssh, probe, log, source, diagnose=False, mode="manual"):
    if ssh.status()['major'] != '7':
        return 'unsupported RouterOS version'
    if dev.get('rest_scheme') != 'https':
        return 'HTTPS required'
    rows = ssh.protocol_rows('/ip/service', ['name', 'disabled', 'port', 'address', 'certificate'])
    row = next((r for r in rows if r['name'] == 'www-ssl'), None)
    if not row:
        return 'www-ssl service missing'
    if str(row['port']) != str(dev.get('rest_port') or 443):
        return 'configured HTTPS port differs from router service'
    missing = row['certificate'] in ('', 'none')
    if missing and mode == 'manual':
        return 'HTTPS certificate must be installed and assigned first (manual mode)'
    if row['disabled'] not in ('true', 'yes', 'false', 'no'):
        return 'unknown service state'
    disabled = row['disabled'] in ('true', 'yes')
    if not disabled and not missing:
        return 'HTTPS already enabled; investigate TLS, credentials or firewall'
    # Never broaden an existing service restriction. Require an explicit source
    # for an unrestricted disabled service, and reject default routes.
    address = row['address']
    try:
        networks = [ipaddress.ip_network(x.strip(), strict=False) for x in (address or source).split(',')]
        if any(n.prefixlen == 0 for n in networks):
            raise ValueError('unrestricted')
    except ValueError:
        return 'restricted management source required in REST settings'
    if not dev.get('verify_tls'):
        return 'enable TLS verification before provisioning'
    if diagnose:
        return 'eligible: ' + ('generate and assign HTTPS certificate' if missing else 'disabled HTTPS service with assigned certificate')
    new_address = ','.join(map(str, networks))
    suffix = '' if address else f' address="{new_address}"'
    log('  REST provisioning: enabling restricted www-ssl service')
    prior_trust = dev.get('rest_trust_pem')
    changed = False
    try:
        if missing:
            name, pem = rest_certificates.install(dev, ssh, mode)
            dev['rest_trust_pem'] = pem
            suffix += ' certificate=' + quote(name)
        changed = True
        ssh.run('/ip service set [find where name="www-ssl"] disabled=no' + suffix)
        probe()
        return 'healthy'
    except Exception:
        dev['rest_trust_pem'] = prior_trust
        if not changed:
            return 'certificate provisioning failed; service unchanged (inspect certificate store)'
        log('  REST verification failed; restoring prior service state')
        try:
            ssh.run('/ip service set [find where name="www-ssl"] disabled=' + ('yes' if disabled else 'no') + ' address=' + quote(address) + ' certificate=' + quote(row['certificate'] or 'none'))
        except Exception:
            return 'ROLLBACK FAILED: inspect www-ssl immediately'
        return 'verification failed; previous service state restored'
