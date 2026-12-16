#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

CSV report: one row per scanned target with the WAF result and every
reconnaissance check, ready to open in Excel (Spanish locale).
'''

import csv
import re
import ssl
from datetime import datetime, timezone

DELIMITER = ';'
LIST_SEPARATOR = '; '
# Characters that make spreadsheet programs evaluate a cell as a formula.
FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')

BASE_COLUMNS = (
    'Target', 'Host', 'Site Status', 'WAF Detected', 'WAF', 'Manufacturer',
    'Detection Method', 'Detection Reason', 'Trigger URL',
)
RECON_COLUMNS = (
    # DNS
    'IP Address', 'IPv4 Addresses', 'IPv6 Addresses', 'CNAME', 'Name Servers',
    'MX Records', 'SPF', 'DMARC',
    # Ping
    'Ping Reachable', 'Ping Method', 'Ping Avg (ms)', 'Packet Loss (%)',
    # HTTP / HTTPS
    'HTTP Status', 'HTTP Response (ms)', 'HTTPS Status', 'HTTPS Response (ms)',
    'HTTP to HTTPS Redirect', 'Final URL',
    # TLS
    'TLS Valid', 'TLS Validation Error', 'TLS Subject', 'TLS Issuer', 'TLS SANs',
    'TLS Valid From', 'TLS Valid Until', 'TLS Days to Expiry', 'TLS Protocol',
    # WHOIS
    'Registrar', 'Domain Created', 'Domain Expires', 'WHOIS Name Servers',
    # Technologies
    'Server', 'X-Powered-By', 'Technologies', 'Security Headers Present',
    'Security Headers Missing', 'robots.txt', 'security.txt',
    # Geo / ASN
    'Country', 'City', 'ISP', 'Organization', 'ASN', 'Hosting Provider',
    # Problems of the individual checks, and checks that do not apply
    'Check Errors', 'Skipped Checks',
)
END_COLUMNS = ('Scanned At (UTC)',)

ISO_DATE_RE = re.compile(r'(\d{4}-\d{2}-\d{2})')


def yes_no(value):
    if value is None:
        return 'Unknown'
    return 'Yes' if value else 'No'


def number(value):
    '''Numbers with a decimal comma, as the Spanish Excel locale expects.'''
    if value is None:
        return ''
    if isinstance(value, float):
        return ('%.2f' % value).rstrip('0').rstrip('.').replace('.', ',')
    return value


def join(values):
    return LIST_SEPARATOR.join(str(v) for v in values or [])


def tls_date(value):
    if not value:
        return ''
    try:
        stamp = ssl.cert_time_to_seconds(value)
    except ValueError:
        return value
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime('%Y-%m-%d')


def whois_date(value):
    if not value:
        return ''
    match = ISO_DATE_RE.search(value)
    return match.group(1) if match else value


WHITESPACE_RE = re.compile(r'\s*[\r\n]+\s*')


def safe_cell(value):
    '''Keep a cell on one line and neutralise text that a spreadsheet would run
    as a formula (CSV injection).'''
    if not isinstance(value, str):
        return value
    value = WHITESPACE_RE.sub(' ', value).strip()
    if value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def _get(data, *keys):
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _status(entry):
    if not isinstance(entry, dict):
        return ''
    if entry.get('error'):
        return 'Error: %s' % entry['error']
    if entry.get('status') is None:
        return ''
    return ('%s %s' % (entry['status'], entry.get('reason') or '')).strip()


def recon_cells(recon):
    '''Map a recon dict to the RECON_COLUMNS cells.'''
    dns = recon.get('dns') or {}
    records = dns.get('records') or {}
    png = recon.get('ping') or {}
    http = recon.get('http') or {}
    tls = recon.get('tls') or {}
    whois = recon.get('whois') or {}
    tech = recon.get('technologies') or {}
    geo = recon.get('geo') or {}

    ping_method = ''
    if png.get('method'):
        ping_method = png['method'].upper() + (':%s' % png['port'] if png.get('port') else '')
    tls_ok = 'valid' in tls and not tls.get('error')
    issuer = tls.get('issuer') or {}
    tech_ok = not tech.get('error') or len(tech) > 1

    errors, skipped = [], []
    for label, part in (('DNS', dns), ('Ping', png), ('HTTP', http), ('TLS', tls),
                        ('WHOIS', whois), ('Technologies', tech), ('Geo/ASN', geo)):
        if isinstance(part, dict) and part.get('error'):
            errors.append('%s: %s' % (label, part['error']))
        if isinstance(part, dict) and part.get('skipped'):
            skipped.append('%s: %s' % (label, part['skipped']))
    for scheme in ('http', 'https'):
        if _get(http, scheme, 'error'):
            errors.append('%s: %s' % (scheme.upper(), http[scheme]['error']))

    return {
        'IP Address': recon.get('ip') or '',
        'IPv4 Addresses': join(records.get('A')),
        'IPv6 Addresses': join(records.get('AAAA')),
        'CNAME': join(records.get('CNAME')),
        'Name Servers': join(records.get('NS')),
        'MX Records': join(records.get('MX')),
        'SPF': dns.get('spf') or '',
        'DMARC': dns.get('dmarc') or '',
        'Ping Reachable': yes_no(png.get('alive')) if 'alive' in png else '',
        'Ping Method': ping_method,
        'Ping Avg (ms)': number(_get(png, 'rtt_ms', 'avg')),
        'Packet Loss (%)': number(png.get('packet_loss')),
        'HTTP Status': _status(http.get('http')),
        'HTTP Response (ms)': number(_get(http, 'http', 'response_time_ms')),
        'HTTPS Status': _status(http.get('https')),
        'HTTPS Response (ms)': number(_get(http, 'https', 'response_time_ms')),
        'HTTP to HTTPS Redirect': yes_no(http.get('http_to_https')) if http and not http.get('error') else '',
        'Final URL': _get(http, 'https', 'final_url') or _get(http, 'http', 'final_url') or '',
        'TLS Valid': yes_no(tls.get('valid')) if tls_ok else '',
        'TLS Validation Error': tls.get('validation_error') or '',
        'TLS Subject': _get(tls, 'subject', 'commonName') or '',
        'TLS Issuer': issuer.get('organizationName') or issuer.get('commonName') or '',
        'TLS SANs': join(tls.get('san')),
        'TLS Valid From': tls_date(tls.get('not_before')),
        'TLS Valid Until': tls_date(tls.get('not_after')),
        'TLS Days to Expiry': tls.get('days_to_expire') if tls.get('days_to_expire') is not None else '',
        'TLS Protocol': ' '.join(x for x in (tls.get('tls_version'), tls.get('cipher')) if x),
        'Registrar': whois.get('registrar') or '',
        'Domain Created': whois_date(whois.get('created')),
        'Domain Expires': whois_date(whois.get('expires')),
        'WHOIS Name Servers': join(whois.get('name_servers')),
        'Server': _get(tech, 'headers', 'Server') or '',
        'X-Powered-By': _get(tech, 'headers', 'X-Powered-By') or '',
        'Technologies': join(tech.get('technologies')),
        'Security Headers Present': join(tech.get('security_headers_present')),
        'Security Headers Missing': join(tech.get('security_headers_missing')),
        'robots.txt': ('Found' if _get(tech, 'robots_txt', 'found') else 'Not found') if tech_ok and 'robots_txt' in tech else '',
        'security.txt': ('Found' if _get(tech, 'security_txt', 'found') else 'Not found') if tech_ok and 'security_txt' in tech else '',
        'Country': geo.get('country') or '',
        'City': geo.get('city') or '',
        'ISP': geo.get('isp') or '',
        'Organization': geo.get('org') or '',
        'ASN': geo.get('asn') or '',
        'Hosting Provider': yes_no(geo.get('hosting')) if 'hosting' in geo else '',
        'Check Errors': ' | '.join(errors),
        'Skipped Checks': ' | '.join(skipped),
    }


def group_by_target(results):
    '''Group result records per target url, keeping the scan order.'''
    groups = {}
    for record in results:
        groups.setdefault(record['url'], []).append(record)
    return groups


def build_rows(results, scan_info=None):
    '''Return (header, rows): exactly one row per target.'''
    scan_info = scan_info or {}
    with_recon = any('recon' in record for record in results)
    header = list(BASE_COLUMNS) + (list(RECON_COLUMNS) if with_recon else []) + list(END_COLUMNS)
    rows = []
    for url, records in group_by_target(results).items():
        info = scan_info.get(url, {})
        detected = [r for r in records if r['detected']]
        signature = [r for r in detected if r['firewall'] != 'Generic']
        recon = next((r['recon'] for r in records if 'recon' in r), {}) or {}
        if signature:
            method = 'Signature'
        elif detected:
            method = 'Generic (behavioural)'
        else:
            method = ''
        row = {
            'Target': url,
            'Host': recon.get('host') or info.get('host', ''),
            'Site Status': 'Down' if info.get('down') else 'Up',
            'WAF Detected': 'Yes' if detected else 'No',
            'WAF': join(r['firewall'] for r in detected),
            'Manufacturer': join(r['manufacturer'] for r in detected),
            'Detection Method': method,
            'Detection Reason': info.get('reason', '') if detected and not signature else '',
            'Trigger URL': next((r['trigger_url'] for r in detected if r['trigger_url']), ''),
            'Scanned At (UTC)': info.get('scanned_at', ''),
        }
        if info.get('down'):
            row['WAF Detected'] = 'Unknown'
        if with_recon:
            row.update(recon_cells(recon))
        rows.append([safe_cell(row.get(column, '')) for column in header])
    return header, rows


def write_csv_report(results, handle, scan_info=None):
    '''Write the report to an open text *handle*.'''
    header, rows = build_rows(results, scan_info)
    writer = csv.writer(handle, delimiter=DELIMITER, quotechar='"',
                        quoting=csv.QUOTE_MINIMAL, lineterminator='\r\n')
    writer.writerow(header)
    writer.writerows(rows)
