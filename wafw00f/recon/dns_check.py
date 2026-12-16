#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

DNS reconnaissance: resolves the common record types of a host.
'''

import ipaddress
import socket

try:
    import dns.exception
    import dns.resolver
    import dns.reversename
    HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover - exercised by monkeypatching
    HAVE_DNSPYTHON = False

RECORD_TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA')


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _fallback_lookup(host):
    '''Resolve A/AAAA records with the standard library only.'''
    result = {'resolver': 'socket', 'records': {'A': [], 'AAAA': []}}
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            key = 'A' if family == socket.AF_INET else 'AAAA'
            if sockaddr[0] not in result['records'][key]:
                result['records'][key].append(sockaddr[0])
    except socket.gaierror as exc:
        result['error'] = str(exc)
    return result


def _add_system_addresses(host, result):
    '''Fill missing A/AAAA records from the system resolver (hosts file, mDNS...).

    dnspython only asks DNS servers, so names such as localhost or entries of
    /etc/hosts would otherwise have no address.
    '''
    records = result['records']
    if records.get('A') or records.get('AAAA'):
        return
    fallback = _fallback_lookup(host)['records']
    if fallback['A'] or fallback['AAAA']:
        records.update(fallback)
        result.pop('error', None)
        result['note'] = 'addresses from the system resolver (not found in DNS)'


def _format_rdata(rtype, rdata):
    if rtype == 'MX':
        return '%s %s' % (rdata.preference, str(rdata.exchange).rstrip('.'))
    if rtype == 'TXT':
        return ''.join(part.decode('utf-8', 'replace') for part in rdata.strings)
    if rtype == 'SOA':
        return '%s %s %s' % (str(rdata.mname).rstrip('.'), str(rdata.rname).rstrip('.'), rdata.serial)
    return str(rdata).rstrip('.')


def _query(resolver, name, rtype):
    try:
        answer = resolver.resolve(name, rtype)
        return [_format_rdata(rtype, r) for r in answer]
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []


def dns_lookup(host, timeout=7):
    '''Return a dict with DNS records, SPF and DMARC information for *host*.'''
    if is_ip(host):
        result = {'resolver': 'socket', 'records': {}, 'ptr': None}
        try:
            result['ptr'] = socket.gethostbyaddr(host)[0]
        except (socket.herror, socket.gaierror, OSError):
            pass
        return result

    if not HAVE_DNSPYTHON:
        result = _fallback_lookup(host)
        result['note'] = 'dnspython not installed: only A/AAAA records resolved'
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    result = {'resolver': 'dnspython', 'records': {}}
    try:
        for rtype in RECORD_TYPES:
            result['records'][rtype] = _query(resolver, host, rtype)
    except dns.resolver.NXDOMAIN:
        result['error'] = 'NXDOMAIN: the domain does not exist'
        _add_system_addresses(host, result)
        return result
    except dns.exception.DNSException as exc:
        result['error'] = '%s: %s' % (type(exc).__name__, exc)
        _add_system_addresses(host, result)
        return result

    _add_system_addresses(host, result)
    spf = [t for t in result['records'].get('TXT', []) if t.lower().startswith('v=spf1')]
    result['spf'] = spf[0] if spf else None
    try:
        dmarc = [t for t in _query(resolver, '_dmarc.' + host, 'TXT')
                 if t.lower().startswith('v=dmarc1')]
    except dns.exception.DNSException:
        dmarc = []
    result['dmarc'] = dmarc[0] if dmarc else None
    return result
