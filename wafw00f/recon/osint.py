#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

Passive OSINT on a site: WHOIS, TLS certificate, technologies and Geo/ASN.
'''

import ipaddress
import os
import re
import socket
import ssl
import tempfile
from datetime import datetime, timezone

import requests

WHOIS_PORT = 43
IANA_WHOIS = 'whois.iana.org'
WHOIS_RAW_LIMIT = 4000
GEO_URL = ('http://ip-api.com/json/%s?fields=status,message,country,countryCode,'
           'regionName,city,isp,org,as,asname,hosting,query')

# ---------------------------------------------------------------- WHOIS

WHOIS_FIELDS = {
    'registrar': (r'^\s*registrar:\s*(.+)$', r'^\s*registrar name:\s*(.+)$',
                  r'^\s*sponsoring registrar:\s*(.+)$', r'^\s*registrant organization:\s*(.+)$'),
    'created': (r'^\s*creation date:\s*(.+)$', r'^\s*created(?: on)?:\s*(.+)$',
                r'^\s*registered(?: on)?:\s*(.+)$', r'^\s*registration time:\s*(.+)$'),
    'expires': (r'^\s*registry expiry date:\s*(.+)$', r'^\s*registrar registration expiration date:\s*(.+)$',
                r'^\s*expir\w*(?: date| on)?:\s*(.+)$', r'^\s*paid-till:\s*(.+)$'),
    'updated': (r'^\s*updated date:\s*(.+)$', r'^\s*last[- ]updated?(?: on)?:\s*(.+)$',
                r'^\s*changed:\s*(.+)$'),
}
NS_RE = re.compile(r'^\s*(?:name server|nserver|nameservers?):\s*(\S+)', re.I | re.M)
STATUS_RE = re.compile(r'^\s*(?:domain )?status:\s*(\S+)', re.I | re.M)
REFER_RE = re.compile(r'^\s*(?:refer|whois|registrar whois server):\s*(\S+)', re.I | re.M)


def whois_query(server, query, timeout=7):
    with socket.create_connection((server, WHOIS_PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + '\r\n').encode('idna'))
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 64 * 1024:
                break
    return b''.join(chunks).decode('utf-8', 'replace')


def parse_whois(text):
    parsed = {}
    for field, patterns in WHOIS_FIELDS.items():
        parsed[field] = None
        for pattern in patterns:
            match = re.search(pattern, text, re.I | re.M)
            if match and match.group(1).strip():
                parsed[field] = match.group(1).strip()
                break
    nameservers = []
    for ns in NS_RE.findall(text):
        ns = ns.lower().rstrip('.')
        if ns not in nameservers:
            nameservers.append(ns)
    parsed['name_servers'] = nameservers
    parsed['status'] = sorted(set(STATUS_RE.findall(text)))
    return parsed


def registered_domain(host):
    '''Best effort guess of the registrable domain (no public suffix list).'''
    labels = host.lower().rstrip('.').split('.')
    if len(labels) <= 2:
        return '.'.join(labels)
    # Second level public suffixes such as co.uk, com.br, go.cr, ac.cr
    if len(labels[-1]) == 2 and labels[-2] in ('co', 'com', 'net', 'org', 'gov', 'go', 'ac',
                                               'edu', 'fi', 'or', 'sa', 'ed', 'gob', 'gub'):
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


# Special-use names (RFC 2606 / RFC 6761 / RFC 6762) that have no WHOIS.
RESERVED_TLDS = ('localhost', 'test', 'invalid', 'example', 'local', 'internal', 'lan',
                 'home', 'corp', 'localdomain', 'onion')


def whois_lookup(domain, timeout=7):
    '''Follow IANA referrals and return the parsed WHOIS of *domain*.'''
    tld = domain.rsplit('.', 1)[-1].lower()
    if '.' not in domain or tld in RESERVED_TLDS:
        return {'domain': domain, 'skipped': 'reserved or local name: no public WHOIS'}
    iana = whois_query(IANA_WHOIS, tld, timeout)
    refer = REFER_RE.search(iana)
    if not refer:
        return {'domain': domain, 'error': 'no WHOIS server found for .%s' % tld}
    server = refer.group(1)
    text = whois_query(server, domain, timeout)
    servers = [server]
    # Thin registries (e.g. .com) point to the registrar's own WHOIS server.
    referral = REFER_RE.search(text)
    if referral and referral.group(1).lower() not in (server.lower(), '') \
            and '.' in referral.group(1):
        try:
            registrar_text = whois_query(referral.group(1), domain, timeout)
            if registrar_text.strip():
                text = text + '\n' + registrar_text
                servers.append(referral.group(1))
        except OSError:
            pass
    result = {'domain': domain, 'servers': servers}
    result.update(parse_whois(text))
    result['raw'] = text[:WHOIS_RAW_LIMIT]
    return result

# ---------------------------------------------------------------- TLS


def _name_to_dict(name):
    return {k: v for rdn in name for (k, v) in rdn}


def _decode_der(der):
    '''Decode a DER certificate into the dict format of getpeercert().'''
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix='.pem')
    try:
        with os.fdopen(fd, 'w') as handle:
            handle.write(pem)
        return ssl._ssl._test_decode_cert(path)  # pylint: disable=protected-access
    finally:
        os.unlink(path)


def _cert_summary(cert):
    not_after = cert.get('notAfter')
    days_left = None
    if not_after:
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
    return {
        'subject': _name_to_dict(cert.get('subject', ())),
        'issuer': _name_to_dict(cert.get('issuer', ())),
        'san': [v for (k, v) in cert.get('subjectAltName', ()) if k == 'DNS'],
        'not_before': cert.get('notBefore'),
        'not_after': not_after,
        'days_to_expire': days_left,
        'serial': cert.get('serialNumber'),
    }


def _handshake(host, port, timeout, context):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(), tls.getpeercert(binary_form=True), \
                tls.version(), tls.cipher()


def tls_certificate(host, port=443, timeout=7):
    '''Retrieve and summarise the TLS certificate presented by *host*.'''
    result = {'valid': True}
    try:
        cert, _, version, cipher = _handshake(host, port, timeout, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        result = {'valid': False, 'validation_error': exc.verify_message or str(exc)}
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        _, der, version, cipher = _handshake(host, port, timeout, context)
        try:
            cert = _decode_der(der)
        except (AttributeError, ssl.SSLError, OSError):
            cert = {}
    result.update(_cert_summary(cert))
    result['tls_version'] = version
    result['cipher'] = cipher[0] if cipher else None
    return result

# ---------------------------------------------------------------- Technologies

SECURITY_HEADERS = ('Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options',
                    'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy')
TECH_HEADERS = ('Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version',
                'X-Generator', 'Via', 'X-Drupal-Cache', 'X-Varnish')
COOKIE_TECH = {
    'PHPSESSID': 'PHP', 'JSESSIONID': 'Java', 'ASP.NET_SessionId': 'ASP.NET',
    'ASPSESSIONID': 'Classic ASP', 'laravel_session': 'Laravel', 'ci_session': 'CodeIgniter',
    'wordpress_': 'WordPress', 'wp-settings': 'WordPress', 'django': 'Django',
    'csrftoken': 'Django', '_rails': 'Ruby on Rails', 'connect.sid': 'Node.js (Express)',
}
BODY_TECH = {
    'wp-content/': 'WordPress', 'Joomla!': 'Joomla', 'Drupal.settings': 'Drupal',
    'cdn.shopify.com': 'Shopify', '__NEXT_DATA__': 'Next.js', 'ng-version=': 'Angular',
    'data-reactroot': 'React', 'jquery': 'jQuery',
}
GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)


def tech_fingerprint(response):
    '''Identify technologies and security headers from an HTTP response.'''
    headers = response.headers
    result = {
        'headers': {h: headers[h] for h in TECH_HEADERS if h in headers},
        'security_headers_present': [h for h in SECURITY_HEADERS if h in headers],
        'security_headers_missing': [h for h in SECURITY_HEADERS if h not in headers],
    }
    technologies = set()
    cookies = headers.get('Set-Cookie', '')
    for marker, tech in COOKIE_TECH.items():
        if marker.lower() in cookies.lower():
            technologies.add(tech)
    try:
        body = response.text or ''
    except (AttributeError, UnicodeDecodeError):
        body = ''
    for marker, tech in BODY_TECH.items():
        if marker.lower() in body.lower():
            technologies.add(tech)
    generator = GENERATOR_RE.search(body)
    result['generator'] = generator.group(1) if generator else None
    if result['generator']:
        technologies.add(result['generator'])
    result['technologies'] = sorted(technologies)
    return result


def well_known_files(base_url, fetch):
    '''Check robots.txt and security.txt; *fetch* is a callable(url) -> response.'''
    files = {}
    for name, path in (('robots_txt', '/robots.txt'),
                       ('security_txt', '/.well-known/security.txt')):
        entry = {'url': base_url.rstrip('/') + path, 'found': False}
        try:
            resp = fetch(entry['url'])
            entry['status'] = resp.status_code
            ctype = resp.headers.get('Content-Type', '')
            if resp.status_code == 200 and 'html' not in ctype.lower():
                entry['found'] = True
                entry['preview'] = resp.text.strip().splitlines()[:10]
        except requests.exceptions.RequestException as exc:
            entry['error'] = str(exc)
        files[name] = entry
    return files

# ---------------------------------------------------------------- Geo / ASN


def geo_asn(ip, timeout=7):
    '''Geolocation and ASN of *ip* using the public ip-api.com service.'''
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        # Never send internal addresses to a third party; they have no Geo/ASN anyway.
        return {'ip': ip, 'skipped': 'private or reserved IP address: not looked up'}
    resp = requests.get(GEO_URL % ip, timeout=timeout)
    data = resp.json()
    if data.get('status') != 'success':
        return {'ip': ip, 'error': data.get('message', 'lookup failed')}
    return {
        'ip': data.get('query', ip),
        'country': data.get('country'),
        'country_code': data.get('countryCode'),
        'region': data.get('regionName'),
        'city': data.get('city'),
        'isp': data.get('isp'),
        'org': data.get('org'),
        'asn': data.get('as'),
        'as_name': data.get('asname'),
        'hosting': data.get('hosting'),
        'source': 'ip-api.com',
    }
