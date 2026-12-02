"""Conservative HTTPS service repair; never change firewall or certificates."""
import ipaddress
import time
from . import db


def repair(dev, ssh, probe, log, source, diagnose=False):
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
    if row['certificate'] in ('', 'none'):
        return 'HTTPS certificate must be installed and assigned first'
    if row['disabled'] not in ('true', 'yes', 'false', 'no'):
        return 'unknown service state'
    disabled = row['disabled'] in ('true', 'yes')
    if not disabled:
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
    if diagnose:
        return 'eligible: disabled HTTPS service with assigned certificate'
    if not dev.get('verify_tls'):
        return 'enable TLS verification and install trusted certificate before provisioning'
    new_address = ','.join(map(str, networks))
    suffix = '' if address else f' address="{new_address}"'
    log('  REST provisioning: enabling restricted www-ssl service')
    try:
        ssh.run('/ip service set [find where name="www-ssl"] disabled=no' + suffix)
        probe()
        return 'healthy'
    except Exception:
        log('  REST verification failed; restoring prior service state')
        try:
            ssh.run('/ip service set [find where name="www-ssl"] disabled=yes' + (' address=""' if not address else ''))
        except Exception:
            return 'ROLLBACK FAILED: inspect www-ssl immediately'
        return 'verification failed; previous service state restored'
