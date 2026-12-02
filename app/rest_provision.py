"""Restricted, idempotent HTTPS repair. Never modify firewall rules or delete certificates."""
import ipaddress
import re
import time
from . import rest_certificates


def quote(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$') + '"'


def _get(ssh, field):
    if field not in ('disabled', 'port', 'certificate', 'address', 'available-from'):
        raise ValueError('unsupported service field')
    # Direct :put is supported on RouterOS 7.25, including typed certificate IDs.
    command = ':put [/ip service get [find where name="www-ssl"] ' + field + ']'
    try:
        text = ssh.run(command)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines and field in ('address', 'available-from', 'certificate'):
            # Require an explicit marker to distinguish an empty restriction from missing output.
            text = ssh.run(':put ("PPVAL|" . [:tostr [/ip service get [find where name="www-ssl"] ' + field + ']])')
            if text.strip() == 'PPVAL|':
                return ''
            raise RuntimeError('empty source response not verified')
        if len(lines) != 1 or lines[0].startswith(('failure:', 'invalid', 'input does not match', 'bad command')):
            raise RuntimeError('unexpected service response')
        return lines[0]
    except Exception as exc:
        raise RuntimeError('could not read www-ssl ' + field + ' (' + failure_hint(exc) + ')') from None


def _assigned_name(ssh, reference):
    if reference in ('', 'none'):
        return 'none'
    try:
        return rest_certificates.resolve_name(ssh, reference)
    except rest_certificates.CertificateProvisionError:
        if not re.fullmatch(r'\*[0-9a-fA-F]+', reference):
            raise
    # Keep the typed service reference inside RouterOS rather than sending its
    # printed representation back as a new certificate selector.
    try:
        output = ssh.run(':local c [/ip service get [find where name="www-ssl"] certificate]; '
                         ':put ("PPID|" . [:tostr $c]); '
                         ':put ("PPNAME|" . [/certificate get $c name]); :put "PPDONE";')
        ids = rest_certificates._tagged(output, 'PPID')
        names = rest_certificates._tagged(output, 'PPNAME')
        if ('PPDONE' in output.split() and len(ids) == len(names) == 1
                and ids[0].lower() == reference.lower() and _valid_certificate_name(names[0])):
            return names[0]
    except Exception:
        pass
    # RouterOS print detail resolves the reference on-device. Read only this
    # exact service, require one name, verify it exists uniquely, and ensure
    # the original reference has not changed during these queries.
    try:
        output = ssh.run('/ip service print detail without-paging where name="www-ssl"')
        services = re.findall(r'(?:^|\s)name=(?:"www-ssl"|www-ssl)(?=\s|$)', output)
        matches = re.findall(r'(?:^|\s)certificate=(?:"([^"\\]+)"|([^\s"=]+))(?=\s|$)', output)
        if len(services) == len(matches) == 1:
            name = matches[0][0] or matches[0][1]
            if _valid_certificate_name(name) and name != 'none':
                lookup = ':foreach i in=[/certificate find where name=' + quote(name) + '] do={:put ("PPNAME|" . [/certificate get $i name])}; :put "PPDONE";'
                result = ssh.run(lookup)
                if ('PPDONE' in result.split() and rest_certificates._tagged(result, 'PPNAME') == [name]
                        and _get(ssh, 'certificate').lower() == reference.lower()):
                    return name
    except Exception:
        pass
    raise rest_certificates.CertificateProvisionError('could not resolve assigned certificate ID; no replacement issued')


def _valid_certificate_name(value):
    return bool(value and not value.startswith(('*', 'failure:', 'invalid', 'input does not match', 'bad command'))
                and not any(ord(c) < 32 or c == '|' for c in value))


def _confirmed_empty_store(ssh):
    try:
        # RouterOS count-only may print its own count in addition to :put.
        count = ssh.run('/certificate print count-only').split()
        check = ssh.run(':put ("PPCOUNT|" . [:len [/certificate find]]); :put "PPDONE";')
        return bool(count and all(x == '0' for x in count)
                    and rest_certificates._tagged(check, 'PPCOUNT') == ['0']
                    and 'PPDONE' in check.split())
    except Exception:
        return False


def read_service(ssh, address_field, recover_stale=False):
    row = {f: _get(ssh, f) for f in ('disabled', 'port', 'certificate', address_field)}
    if row['disabled'].lower() not in ('true', 'yes', 'false', 'no', '0', '1') or not row['port'].isdigit():
        raise RuntimeError('unknown www-ssl state')
    row['disabled'] = row['disabled'].lower() in ('true', 'yes', '1')
    row['port'] = str(int(row['port']))
    reference = row['certificate']
    try:
        row['certificate'] = _assigned_name(ssh, reference)
    except rest_certificates.CertificateProvisionError:
        if (not recover_stale or not re.fullmatch(r'\*[0-9a-fA-F]+', reference)
                or not _confirmed_empty_store(ssh) or _get(ssh, 'certificate') != reference):
            raise
        row['certificate'] = 'none'
        row['_stale_reference'] = reference
    row['address'] = row.pop(address_field)
    return row


def service_fields(ssh, status):
    """Prefer the property exposed by the actual static service, not a version guess."""
    try:
        output = ssh.run('/ip service print detail without-paging where name="www-ssl"') or ''
        if len(re.findall(r'(?:^|\s)name=(?:"www-ssl"|www-ssl)(?=\s|$)', output)) == 1:
            fields = [f for f in ('available-from', 'address')
                      if re.search(r'(?:^|\s)' + f + r'=', output)]
            if len(fields) == 1:
                # Do not fall back to an obsolete alias when the canonical field is known.
                return fields
    except Exception:
        pass
    version = re.match(r'7\.(\d+)', status.get('installed', ''))
    first = 'available-from' if version and int(version.group(1)) >= 24 else 'address'
    return [first] if version else []


def _networks(value):
    if not value.strip():
        return []
    return [ipaddress.ip_network(s.strip(), strict=False) for s in re.split(r'[,;\s]+', value) if s.strip()]


def _differences(actual, expected):
    differences = []
    for field in ('disabled', 'port', 'certificate', 'address'):
        if field == 'address':
            left, right = set(_networks(actual[field])), set(_networks(expected[field]))
            equal = left == right
        elif field == 'port':
            equal = int(actual[field]) == int(expected[field])
        else:
            equal = actual[field] == expected[field]
        if not equal:
            differences.append(field)
    return differences


def _same(a, b):
    return not _differences(a, b)


def _verify_service(ssh, expected, field, log, attempts=3):
    for attempt in range(attempts):
        actual = read_service(ssh, field)
        differences = _differences(actual, expected)
        if not differences:
            return
        for key in differences:
            # repr escapes control characters; never log credentials or key material.
            log(f'  www-ssl readback {key}: expected={expected[key]!r}; actual={actual[key]!r}')
        if attempt + 1 < attempts:
            time.sleep(1)
    raise RuntimeError('www-ssl readback mismatch')


def _set(ssh, row, field):
    ssh.run('/ip service set [find where name="www-ssl"] disabled=' + ('yes' if row['disabled'] else 'no')
            + ' ' + field + '=' + quote(','.join(map(str, _networks(row['address'])))) + ' certificate=' + quote(row['certificate']))


def repair(dev, ssh, probe, log, source, diagnose=False, mode='manual', renew=False):
    status = ssh.status()
    if status['major'] != '7':
        return 'unsupported RouterOS version'
    if dev.get('rest_scheme') != 'https' or not dev.get('verify_tls'):
        return 'HTTPS and TLS verification required'
    row = None
    for field in service_fields(ssh, status):
        try:
            row = read_service(ssh, field, recover_stale=mode in ('self', 'ca'))
            break
        except Exception as exc:
            detail = str(exc) if isinstance(exc, (RuntimeError, rest_certificates.CertificateProvisionError)) and str(exc).startswith(('could not read www-ssl ', 'could not resolve assigned certificate ID', 'unknown www-ssl state')) else failure_hint(exc)
            log(f'  REST www-ssl read using {field}: {detail}')
            continue
    if row is None:
        return 'could not read www-ssl configuration; no changes made'
    log(f'  REST www-ssl source property: {field} (RouterOS {status.get("installed", "unknown")})')
    if row['port'] != str(dev.get('rest_port') or 443):
        return 'configured HTTPS port differs from router service'
    stale = row.pop('_stale_reference', None)
    if stale:
        log('  REST provisioning: confirmed empty certificate store and stale service reference; safe rollback target is disabled HTTPS with no certificate')
        row['disabled'] = True
    missing = row['certificate'] == 'none' 
    if missing and mode == 'manual':
        return 'HTTPS certificate must be installed and assigned first (manual mode)'
    try:
        nets = _networks(row['address'] or source)
        if not nets or any(n.prefixlen == 0 for n in nets):
            raise ValueError('unrestricted')
    except ValueError:
        return 'restricted management source required in REST settings'
    if diagnose:
        return 'eligible: ' + ('recover or issue HTTPS certificate' if missing else 'verify existing HTTPS certificate and service')
    target = dict(row, disabled=False, address=','.join(map(str, nets)))
    if row['address'] and source and set(_networks(row['address'])) != set(_networks(source)):
        log('  REST provisioning: preserving existing router restriction; configured source does not override it')
    log(f'  REST provisioning: configured source {source or "(none)"}; effective service restriction {target["address"]}')
    prior_trust = dev.get('rest_trust_pem')
    changed = False
    recovered_assigned = False
    stage = 'certificate recovery'
    try:
        if renew:
            if missing or mode not in ('self', 'ca'):
                return 'renewal skipped: requires an assigned managed certificate in automatic certificate mode'
            name, pem = rest_certificates.renewal_candidate(dev, ssh, mode, row['certificate'])
        else:
            name, pem = rest_certificates.find_reusable(dev, ssh, mode, '' if missing else row['certificate'])
        if not name:
            if dev.get('rest_pending_cert'):
                raise rest_certificates.CertificateProvisionError('previous import outcome unresolved; inspect certificate store and clear issuance guard before issuing again')
            stage = 'certificate issuance'
            log('  REST provisioning: no suitable existing managed certificate; issuing one')
            name, pem = rest_certificates.install(dev, ssh, mode)
        else:
            log(f'  REST provisioning: reusing certificate {name}')
        target['certificate'] = name
        dev['rest_trust_pem'] = pem
        recovered_assigned = bool(pem and not missing and name == row['certificate'] and mode in ('self', 'ca'))
        stage = 'service configuration'
        if stale or not _same(row, target):
            changed = True  # command could partly apply before returning an error
            # Stage the restriction with HTTPS disabled; never enable before readback.
            staged = dict(target, disabled=True)
            _set(ssh, staged, field)
            _verify_service(ssh, staged, field, log)
            ssh.run('/ip service set [find where name="www-ssl"] disabled=no')
        _verify_service(ssh, target, field, log)
        log(f'  REST provisioning: verified www-ssl enabled on port {target["port"]}, certificate assigned')
        stage = 'REST verification'
        if changed:
            time.sleep(2)
        for attempt in range(1, 4):
            try:
                probe()
                return 'healthy'
            except Exception as exc:
                hint = failure_hint(exc)
                endpoint = re.search(r'REST GET (/system/(?:resource|identity|package/update|routerboard)):', str(exc))
                location = f' at {endpoint.group(1)}' if endpoint else ''
                log(f'  REST verification attempt {attempt}/3{location}: {hint}')
                if attempt == 3 or hint not in ('connection refused', 'connection timed out', 'connection closed; check source restriction or firewall'):
                    raise
                time.sleep(attempt * 2)
    except Exception as exc:
        dev['rest_trust_pem'] = prior_trust
        # Retain independently verified public trust only for the certificate already
        # assigned before this run, and only after service readback/verified rollback.
        if recovered_assigned and stage == 'REST verification' and not changed:
            dev['rest_trust_pem'] = pem
            dev['_recovered_assigned_trust'] = True
        detail = str(exc) if isinstance(exc, rest_certificates.CertificateProvisionError) else failure_hint(exc)
        if not changed:
            return f'{stage.lower()} failed ({detail}); service unchanged'
        log(f'  {stage} failed ({detail}); restoring ' + ('safe disabled service state (stale certificate cannot be restored)' if stale else 'prior service state'))
        try:
            _set(ssh, row, field)
            _verify_service(ssh, row, field, log)
        except Exception:
            return 'ROLLBACK NOT VERIFIED: inspect www-ssl immediately'
        if recovered_assigned:
            dev['rest_trust_pem'] = pem
            dev['_recovered_assigned_trust'] = True
        return f'{stage.lower()} failed ({detail}); ' + ('safe disabled service state restored and verified' if stale else 'previous service state restored and verified')


def failure_hint(exc):
    text = str(exc).lower()
    for needles, label in (
        (('www-ssl readback mismatch',), 'www-ssl configuration did not match requested state'),
        (('hostname mismatch', 'ip address mismatch'), 'certificate name mismatch'),
        (('certificate_verify_failed', 'certificate verify failed', 'self-signed certificate'), 'TLS certificate verification failed'),
        (('-> 401', '-> 403'), 'REST authentication or authorization rejected'),
        (('-> 404',), 'REST endpoint not found'),
        (('connection refused',), 'connection refused'),
        (('timeout', 'timed out'), 'connection timed out'),
        (('expected end of command', 'syntax error', 'no such item', 'bad command name'), 'RouterOS command or property rejected'),
        (('permission denied', 'not enough permissions'), 'RouterOS permission denied'),
        (('connection reset', 'server disconnected', 'eof', 'connection closed'), 'connection closed; check source restriction or firewall'),
    ):
        if any(needle in text for needle in needles):
            return label
    return type(exc).__name__
