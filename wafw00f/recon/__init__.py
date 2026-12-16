#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

Reconnaissance of a target besides WAF detection: DNS, ping, HTTP/HTTPS
status and OSINT (WHOIS, TLS certificate, technologies, Geo/ASN).
'''

import logging
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from wafw00f.recon.dns_check import dns_lookup, is_ip
from wafw00f.recon.http_check import fetch, http_status, short_error
from wafw00f.recon.osint import (geo_asn, registered_domain, tech_fingerprint,
                                 tls_certificate, well_known_files, whois_lookup)
from wafw00f.recon.ping_check import ping

log = logging.getLogger('wafw00f')


def _safe(func, *args, **kwargs):
    '''Run *func* and turn any exception into an error entry.'''
    try:
        return func(*args, **kwargs)
    except Exception as exc:  # pylint: disable=broad-except
        log.debug('Recon step %s failed: %r', getattr(func, '__name__', func), exc)
        reason = short_error(exc)
        if reason == str(exc):
            reason = '%s: %s' % (type(exc).__name__, reason)
        return {'error': reason}


def _first_ip(dns_result, host):
    if is_ip(host):
        return host
    records = (dns_result or {}).get('records', {})
    for rtype in ('A', 'AAAA'):
        if records.get(rtype):
            return records[rtype][0]
    return None


def run_recon(target_url, timeout=7, extraheaders=None, proxies=None):
    '''Run every reconnaissance step against *target_url* and return a dict.'''
    parsed = urlparse(target_url)
    host = parsed.hostname or target_url
    path = parsed.path or '/'
    try:
        port = parsed.port
    except ValueError:
        port = None
    default_port = {'http': 80, 'https': 443}.get(parsed.scheme)
    if port == default_port:
        port = None
    headers = None
    if extraheaders:
        from wafw00f.lib.evillib import def_headers  # pylint: disable=import-outside-toplevel
        headers = dict(def_headers)
        headers.update(extraheaders)

    result = {'host': host}
    with ThreadPoolExecutor(max_workers=6) as pool:
        dns_f = pool.submit(_safe, dns_lookup, host, timeout)
        ping_f = pool.submit(_safe, ping, host, timeout, 3, port)
        http_f = pool.submit(_safe, http_status, host, path, timeout, headers, proxies,
                             port, parsed.scheme)
        tls_port = port if port and parsed.scheme == 'https' else 443
        tls_f = pool.submit(_safe, tls_certificate, host, tls_port, timeout)
        whois_f = None
        if not is_ip(host):
            whois_f = pool.submit(_safe, whois_lookup, registered_domain(host), timeout)

        result['dns'] = dns_f.result()
        result['ip'] = _first_ip(result['dns'], host)
        geo_f = pool.submit(_safe, geo_asn, result['ip'], timeout) if result['ip'] else None

        result['ping'] = ping_f.result()
        result['http'] = http_f.result()
        result['tls'] = tls_f.result()
        result['whois'] = whois_f.result() if whois_f else {'error': 'target is an IP address'}
        result['geo'] = geo_f.result() if geo_f else {'error': 'no IP address resolved'}

    # Technologies come from the final response of the HTTPS (or HTTP) check.
    response, base_url = None, None
    for scheme in ('https', 'http'):
        entry = result['http'].get(scheme) if isinstance(result['http'], dict) else None
        if entry and entry.get('_response') is not None and response is None:
            response = entry['_response']
            final = urlparse(entry['final_url'])
            base_url = '%s://%s' % (final.scheme, final.netloc)
        if entry:
            entry.pop('_response', None)
    if response is not None:
        tech = _safe(tech_fingerprint, response)
        tech.update(_safe(well_known_files, base_url,
                          lambda url: fetch(url, timeout, headers, proxies)))
        result['technologies'] = tech
    else:
        result['technologies'] = {'error': 'no HTTP response to analyse'}
    return result


def summarize(recon):
    '''Flat one-level summary of a recon dict, used for CSV output.'''
    def get(*keys):
        value = recon
        for key in keys:
            if not isinstance(value, dict):
                return None
            value = value.get(key)
        return value

    rtt = get('ping', 'rtt_ms')
    missing = get('technologies', 'security_headers_missing')
    return {
        'ip': recon.get('ip'),
        'ping_alive': get('ping', 'alive'),
        'ping_ms': rtt.get('avg') if isinstance(rtt, dict) else None,
        'ping_method': get('ping', 'method'),
        'http_status': get('http', 'http', 'status'),
        'https_status': get('http', 'https', 'status'),
        'http_to_https': get('http', 'http_to_https'),
        'tls_issuer': get('tls', 'issuer', 'organizationName') or get('tls', 'issuer', 'commonName'),
        'tls_expires': get('tls', 'not_after'),
        'whois_registrar': get('whois', 'registrar'),
        'whois_expires': get('whois', 'expires'),
        'server': get('technologies', 'headers', 'Server'),
        'country': get('geo', 'country'),
        'asn': get('geo', 'asn'),
        'missing_security_headers': ' '.join(missing) if isinstance(missing, list) else None,
    }
