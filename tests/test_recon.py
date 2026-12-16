"""Tests for the reconnaissance package (DNS, ping, HTTP/HTTPS, OSINT)."""

import socket
import ssl
import subprocess
import sys
from types import SimpleNamespace

import dns.resolver
import pytest
import requests
import responses

from wafw00f import recon
from wafw00f.main import buildResultRecord, flattenRecord, getTextResults
from wafw00f.recon import dns_check, http_check, osint, ping_check

LINUX_PING = """PING example.test (192.0.2.1) 56(84) bytes of data.
64 bytes from 192.0.2.1: icmp_seq=1 ttl=56 time=10.1 ms

--- example.test ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 10.100/12.200/15.300/2.100 ms
"""
WINDOWS_PING = """Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 9ms, Maximum = 15ms, Average = 12ms
"""


# ----------------------------------------------------------------- DNS

class _Rdata:
    def __init__(self, text, **attrs):
        self.text = text
        self.__dict__.update(attrs)

    def __str__(self):
        return self.text


def _fake_resolve(answers):
    def resolve(self, name, rtype):
        key = (name, rtype)
        if key not in answers:
            raise dns.resolver.NoAnswer()
        value = answers[key]
        if isinstance(value, Exception):
            raise value
        return value
    return resolve


class TestDns:
    def test_records_spf_and_dmarc(self, monkeypatch):
        answers = {
            ('example.test', 'A'): [_Rdata('192.0.2.1')],
            ('example.test', 'MX'): [_Rdata('', preference=10, exchange='mx.example.test.')],
            ('example.test', 'NS'): [_Rdata('ns1.example.test.')],
            ('example.test', 'TXT'): [_Rdata('', strings=[b'v=spf1 -all']),
                                      _Rdata('', strings=[b'google-site=abc'])],
            ('_dmarc.example.test', 'TXT'): [_Rdata('', strings=[b'v=DMARC1; p=reject'])],
        }
        monkeypatch.setattr(dns.resolver.Resolver, 'resolve', _fake_resolve(answers))
        result = dns_check.dns_lookup('example.test')
        assert result['records']['A'] == ['192.0.2.1']
        assert result['records']['MX'] == ['10 mx.example.test']
        assert result['records']['NS'] == ['ns1.example.test']
        assert result['records']['AAAA'] == []
        assert result['spf'] == 'v=spf1 -all'
        assert result['dmarc'] == 'v=DMARC1; p=reject'

    def test_nxdomain(self, monkeypatch):
        answers = {('nope.test', 'A'): dns.resolver.NXDOMAIN()}
        monkeypatch.setattr(dns.resolver.Resolver, 'resolve', _fake_resolve(answers))
        result = dns_check.dns_lookup('nope.test')
        assert 'NXDOMAIN' in result['error']

    def test_fallback_without_dnspython(self, monkeypatch):
        monkeypatch.setattr(dns_check, 'HAVE_DNSPYTHON', False)
        monkeypatch.setattr(socket, 'getaddrinfo', lambda host, port: [
            (socket.AF_INET, None, None, None, ('192.0.2.1', 0)),
            (socket.AF_INET6, None, None, None, ('2001:db8::1', 0, 0, 0)),
        ])
        result = dns_check.dns_lookup('example.test')
        assert result['resolver'] == 'socket'
        assert result['records'] == {'A': ['192.0.2.1'], 'AAAA': ['2001:db8::1']}
        assert 'dnspython' in result['note']

    def test_ip_target_does_reverse_lookup(self, monkeypatch):
        monkeypatch.setattr(socket, 'gethostbyaddr', lambda ip: ('host.example.test', [], [ip]))
        result = dns_check.dns_lookup('192.0.2.1')
        assert result['ptr'] == 'host.example.test'


# ----------------------------------------------------------------- Ping

class TestPing:
    def test_parse_linux_output(self):
        parsed = ping_check.parse_ping_output(LINUX_PING)
        assert parsed == {'packet_loss': 0.0,
                          'rtt_ms': {'min': 10.1, 'avg': 12.2, 'max': 15.3}}

    def test_parse_windows_output(self):
        parsed = ping_check.parse_ping_output(WINDOWS_PING)
        assert parsed == {'packet_loss': 0.0, 'rtt_ms': {'min': 9.0, 'avg': 12.0, 'max': 15.0}}

    def test_icmp_success(self, monkeypatch):
        monkeypatch.setattr(ping_check.shutil, 'which', lambda name: '/bin/ping')
        monkeypatch.setattr(subprocess, 'run', lambda *a, **k: SimpleNamespace(
            returncode=0, stdout=LINUX_PING, stderr=''))
        result = ping_check.ping('example.test')
        assert result['method'] == 'icmp'
        assert result['alive'] is True
        assert result['rtt_ms']['avg'] == 12.2

    def test_tcp_fallback_when_ping_missing(self, monkeypatch):
        monkeypatch.setattr(ping_check.shutil, 'which', lambda name: None)

        class _Conn:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        monkeypatch.setattr(socket, 'create_connection', lambda addr, timeout: _Conn())
        result = ping_check.ping('example.test')
        assert result['method'] == 'tcp'
        assert result['alive'] is True
        assert result['port'] == 443
        assert result['icmp_error'] == 'ping binary not available'

    def test_unreachable(self, monkeypatch):
        monkeypatch.setattr(ping_check.shutil, 'which', lambda name: None)

        def refuse(addr, timeout):
            raise ConnectionRefusedError('refused')

        monkeypatch.setattr(socket, 'create_connection', refuse)
        result = ping_check.ping('example.test')
        assert result['alive'] is False
        assert result['packet_loss'] == 100.0
        assert '443' in result['error'] and '80' in result['error']

    def test_windows_command(self, monkeypatch):
        monkeypatch.setattr(sys, 'platform', 'win32')
        assert ping_check._ping_command('h', 3, 2) == ['ping', '-n', '3', '-w', '2000', 'h']


# ----------------------------------------------------------------- HTTP/HTTPS

class TestHttpStatus:
    @responses.activate
    def test_http_redirects_to_https(self):
        responses.add(responses.GET, 'http://example.test/', status=301,
                      headers={'Location': 'https://example.test/'})
        responses.add(responses.GET, 'https://example.test/', status=200, body='ok')
        result = http_check.http_status('example.test')
        assert result['http']['status'] == 301
        assert result['http']['redirects'] == [{'status': 301, 'location': 'https://example.test/'}]
        assert result['http']['final_status'] == 200
        assert result['https']['status'] == 200
        assert result['http_to_https'] is True

    @responses.activate
    def test_errors_are_reported(self):
        responses.add(responses.GET, 'http://example.test/', status=200, body='plain')
        responses.add(responses.GET, 'https://example.test/',
                      body=requests.exceptions.SSLError('bad certificate'))
        result = http_check.http_status('example.test')
        assert result['http']['status'] == 200
        assert result['http_to_https'] is False
        assert result['https']['status'] is None
        assert result['https']['error'].startswith('SSL error')

    @responses.activate
    def test_timeout(self):
        responses.add(responses.GET, 'http://example.test/',
                      body=requests.exceptions.ConnectTimeout())
        result = http_check.check_scheme('http', 'example.test', timeout=3)
        assert result['error'] == 'timeout after 3s'


# ----------------------------------------------------------------- WHOIS

IANA_REPLY = 'domain:       CR\nrefer:        whois.nic.cr\n'
REGISTRY_REPLY = """domain:       example.cr
registrar:    Registrar Ejemplo S.A.
registered:   2001-05-10 00:00:00
changed:      2025-04-01 12:00:00
expire:       2027-05-10
nserver:      NS1.EXAMPLE.CR
nserver:      ns2.example.cr
status:       active
"""


class TestWhois:
    def test_follows_iana_referral(self, monkeypatch):
        queried = []

        def fake_query(server, query, timeout=7):
            queried.append((server, query))
            return IANA_REPLY if server == osint.IANA_WHOIS else REGISTRY_REPLY

        monkeypatch.setattr(osint, 'whois_query', fake_query)
        result = osint.whois_lookup('example.cr')
        assert queried == [('whois.iana.org', 'cr'), ('whois.nic.cr', 'example.cr')]
        assert result['registrar'] == 'Registrar Ejemplo S.A.'
        assert result['created'] == '2001-05-10 00:00:00'
        assert result['expires'] == '2027-05-10'
        assert result['updated'] == '2025-04-01 12:00:00'
        assert result['name_servers'] == ['ns1.example.cr', 'ns2.example.cr']
        assert result['status'] == ['active']

    def test_thin_registry_follows_registrar(self, monkeypatch):
        replies = {
            osint.IANA_WHOIS: 'refer: whois.verisign-grs.com\n',
            'whois.verisign-grs.com': ('Registrar WHOIS Server: whois.registrar.test\n'
                                       'Registry Expiry Date: 2030-01-01T00:00:00Z\n'),
            'whois.registrar.test': 'Registrar: Registrar Test LLC\n',
        }
        monkeypatch.setattr(osint, 'whois_query', lambda s, q, timeout=7: replies[s])
        result = osint.whois_lookup('example.com')
        assert result['servers'] == ['whois.verisign-grs.com', 'whois.registrar.test']
        assert result['expires'] == '2030-01-01T00:00:00Z'
        assert result['registrar'] == 'Registrar Test LLC'

    @pytest.mark.parametrize('host, domain', [
        ('www.example.com', 'example.com'),
        ('example.com', 'example.com'),
        ('shop.example.co.cr', 'example.co.cr'),
        ('a.b.example.org', 'example.org'),
    ])
    def test_registered_domain(self, host, domain):
        assert osint.registered_domain(host) == domain


# ----------------------------------------------------------------- TLS

PEER_CERT = {
    'subject': ((('commonName', 'example.test'),),),
    'issuer': ((('organizationName', 'Test CA'),), (('commonName', 'Test CA R1'),)),
    'subjectAltName': (('DNS', 'example.test'), ('DNS', 'www.example.test')),
    'notBefore': 'Jan  1 00:00:00 2026 GMT',
    'notAfter': 'Jan  1 00:00:00 2099 GMT',
    'serialNumber': '01AB',
}


class TestTls:
    def test_valid_certificate(self, monkeypatch):
        monkeypatch.setattr(osint, '_handshake', lambda h, p, t, c: (
            PEER_CERT, b'der', 'TLSv1.3', ('TLS_AES_128_GCM_SHA256', 'TLSv1.3', 128)))
        result = osint.tls_certificate('example.test')
        assert result['valid'] is True
        assert result['subject'] == {'commonName': 'example.test'}
        assert result['issuer']['organizationName'] == 'Test CA'
        assert result['san'] == ['example.test', 'www.example.test']
        assert result['days_to_expire'] > 365 * 50
        assert result['tls_version'] == 'TLSv1.3'
        assert result['cipher'] == 'TLS_AES_128_GCM_SHA256'

    def test_invalid_certificate_is_still_described(self, monkeypatch):
        calls = []

        def handshake(host, port, timeout, context):
            calls.append(context.verify_mode)
            if context.verify_mode == ssl.CERT_REQUIRED:
                err = ssl.SSLCertVerificationError('verify failed')
                err.verify_message = 'self-signed certificate'
                raise err
            return {}, b'der', 'TLSv1.2', ('ECDHE-RSA-AES128-GCM-SHA256', 'TLSv1.2', 128)

        monkeypatch.setattr(osint, '_handshake', handshake)
        monkeypatch.setattr(osint, '_decode_der', lambda der: PEER_CERT)
        result = osint.tls_certificate('example.test')
        assert calls == [ssl.CERT_REQUIRED, ssl.CERT_NONE]
        assert result['valid'] is False
        assert result['validation_error'] == 'self-signed certificate'
        assert result['subject'] == {'commonName': 'example.test'}


# ----------------------------------------------------------------- Technologies

class TestTechnologies:
    def test_fingerprint(self):
        response = SimpleNamespace(
            headers={'Server': 'nginx/1.25', 'X-Powered-By': 'PHP/8.2',
                     'Set-Cookie': 'PHPSESSID=abc; path=/',
                     'X-Frame-Options': 'DENY'},
            text='<html><meta name="generator" content="WordPress 6.5">'
                 '<link href="/wp-content/x.css"></html>')
        result = osint.tech_fingerprint(response)
        assert result['headers'] == {'Server': 'nginx/1.25', 'X-Powered-By': 'PHP/8.2'}
        assert result['generator'] == 'WordPress 6.5'
        assert {'PHP', 'WordPress', 'WordPress 6.5'} <= set(result['technologies'])
        assert result['security_headers_present'] == ['X-Frame-Options']
        assert 'Strict-Transport-Security' in result['security_headers_missing']

    def test_well_known_files(self):
        def fetch(url):
            if url.endswith('robots.txt'):
                return SimpleNamespace(status_code=200, headers={'Content-Type': 'text/plain'},
                                       text='User-agent: *\nDisallow: /admin\n')
            # Soft 404: an HTML page served with 200 is not a security.txt
            return SimpleNamespace(status_code=200, headers={'Content-Type': 'text/html'},
                                   text='<html>not found</html>')

        result = osint.well_known_files('https://example.test/', fetch)
        assert result['robots_txt']['found'] is True
        assert result['robots_txt']['preview'] == ['User-agent: *', 'Disallow: /admin']
        assert result['security_txt']['found'] is False


# ----------------------------------------------------------------- Geo/ASN

class TestGeo:
    @responses.activate
    def test_success(self):
        responses.add(responses.GET, 'http://ip-api.com/json/8.8.8.8', json={
            'status': 'success', 'country': 'Costa Rica', 'countryCode': 'CR',
            'regionName': 'San José', 'city': 'San José', 'isp': 'ISP', 'org': 'Org',
            'as': 'AS64496 Example', 'asname': 'EXAMPLE', 'hosting': False,
            'query': '8.8.8.8'})
        result = osint.geo_asn('8.8.8.8')
        assert result['country'] == 'Costa Rica'
        assert result['asn'] == 'AS64496 Example'
        assert result['source'] == 'ip-api.com'

    @responses.activate
    def test_failure(self):
        responses.add(responses.GET, 'http://ip-api.com/json/1.1.1.1',
                      json={'status': 'fail', 'message': 'quota exceeded'})
        assert osint.geo_asn('1.1.1.1') == {'ip': '1.1.1.1', 'error': 'quota exceeded'}


# ----------------------------------------------------------------- run_recon

class TestRunRecon:
    def test_failures_are_isolated(self, monkeypatch):
        monkeypatch.setattr(recon, 'dns_lookup', lambda host, timeout: {
            'resolver': 'dnspython', 'records': {'A': ['192.0.2.1']}})

        def boom(*args, **kwargs):
            raise OSError('network unreachable')

        monkeypatch.setattr(recon, 'ping', boom)
        monkeypatch.setattr(recon, 'whois_lookup', boom)
        monkeypatch.setattr(recon, 'tls_certificate', lambda *a: {'valid': True})
        monkeypatch.setattr(recon, 'geo_asn', lambda ip, timeout: {'ip': ip, 'country': 'CR'})
        response = SimpleNamespace(headers={'Server': 'test'}, text='')
        monkeypatch.setattr(recon, 'http_status', lambda *a: {
            'http': {'status': 301, 'final_url': 'https://example.test/', '_response': response},
            'https': {'status': 200, 'final_url': 'https://example.test/', '_response': response},
            'http_to_https': True})
        monkeypatch.setattr(recon, 'well_known_files', lambda base, fetch: {})

        result = recon.run_recon('https://www.example.test/')
        assert result['ip'] == '192.0.2.1'
        assert result['ping'] == {'error': 'OSError: network unreachable'}
        assert result['whois'] == {'error': 'OSError: network unreachable'}
        assert result['geo']['country'] == 'CR'
        assert result['technologies']['headers'] == {'Server': 'test'}
        assert '_response' not in result['http']['http']
        assert '_response' not in result['http']['https']

    def test_summarize_handles_errors(self):
        summary = recon.summarize({'ping': {'error': 'x'}, 'tls': {'error': 'y'}})
        assert summary['ip'] is None
        assert summary['ping_ms'] is None
        assert summary['tls_issuer'] is None


# ----------------------------------------------------------------- main() integration

class TestMainIntegration:
    def test_record_includes_and_flattens_recon(self, fake_recon):
        from tests.conftest import FAKE_RECON
        record = buildResultRecord('https://example.test', None, None, FAKE_RECON)
        assert record['recon'] is FAKE_RECON
        flat = flattenRecord(record)
        assert 'recon' not in flat
        assert flat['ip'] == '192.0.2.10'
        assert flat['https_status'] == 200
        assert flat['tls_issuer'] == 'Test CA'
        assert flat['missing_security_headers'] == 'Permissions-Policy'

    def test_text_output_ignores_recon(self):
        from tests.conftest import FAKE_RECON
        record = buildResultRecord('https://example.test', None, None, FAKE_RECON)
        lines = getTextResults([record])
        assert 'Costa Rica' not in lines[0]
        assert 'None (None)' in lines[0]

    @pytest.mark.parametrize('extra, expected_calls', [([], 1), (['--no-recon'], 0)])
    def test_no_recon_flag(self, monkeypatch, fake_recon, tmp_path, extra, expected_calls):
        from requests.adapters import HTTPAdapter
        from requests.models import Response

        def send(adapter, request, **kwargs):
            resp = Response()
            resp.status_code, resp.reason, resp.url = 200, 'OK', request.url
            resp._content, resp._content_consumed, resp.raw = b'ok', True, None
            return resp

        monkeypatch.setattr(HTTPAdapter, 'send', send)
        out = tmp_path / 'out.json'
        monkeypatch.setattr(sys, 'argv', ['wafw00f', '-o', str(out)] + extra + ['https://example.test/'])
        from wafw00f.main import main
        main()
        assert len(fake_recon) == expected_calls
        import json
        data = json.loads(out.read_text())
        assert ('recon' in data[0]) == bool(expected_calls)


# ----------------------------------------------------------------- regressions found by manual testing

class TestPortsAndHosts:
    @responses.activate
    def test_explicit_port_is_used_for_its_scheme(self):
        responses.add(responses.GET, 'http://example.test:8080/', status=200, body='ok')
        responses.add(responses.GET, 'https://example.test/', status=200, body='ok')
        result = http_check.http_status('example.test', port=8080, port_scheme='http')
        assert result['http']['url'] == 'http://example.test:8080/'
        assert result['http']['status'] == 200
        assert result['https']['url'] == 'https://example.test/'

    @responses.activate
    def test_ipv6_host_gets_brackets(self):
        responses.add(responses.GET, 'http://[2001:db8::1]:8080/', status=200, body='ok')
        responses.add(responses.GET, 'https://[2001:db8::1]/', status=200, body='ok')
        result = http_check.http_status('2001:db8::1', port=8080, port_scheme='http')
        assert result['http']['status'] == 200
        assert result['https']['status'] == 200

    @responses.activate
    def test_unknown_redirect_when_http_fails(self):
        responses.add(responses.GET, 'http://example.test/',
                      body=requests.exceptions.ConnectionError('refused'))
        responses.add(responses.GET, 'https://example.test/', status=200, body='ok')
        assert http_check.http_status('example.test')['http_to_https'] is None

    @pytest.mark.parametrize('message, expected', [
        ("HTTPConnectionPool(host='h', port=80): Max retries exceeded with url: / (Caused by "
         "NewConnectionError(\"...: Failed to establish a new connection: [Errno 111] "
         "Connection refused\"))", 'connection refused'),
        ("HTTPConnectionPool(host='h', port=80): Max retries exceeded (Caused by "
         "NameResolutionError(\"Failed to resolve 'h' ([Errno -2] Name or service not known)\"))",
         'could not resolve host'),
        ("Caused by ProxyError('Unable to connect to proxy', OSError('Tunnel connection failed: "
         "403 Forbidden'))", 'proxy refused the connection'),
        ("Caused by NameResolutionError(\"Failed to resolve '::1' ([Errno -9] Address family "
         "for hostname not supported)\")", 'address family (IPv4/IPv6) not supported on this network'),
    ])
    def test_short_error_messages(self, message, expected):
        exc = requests.exceptions.ConnectionError(message)
        assert http_check.short_error(exc) == expected

    def test_tcp_ping_tries_explicit_port_first(self, monkeypatch):
        tried = []

        def connect(addr, timeout):
            tried.append(addr[1])
            raise ConnectionRefusedError('refused')

        monkeypatch.setattr(socket, 'create_connection', connect)
        ping_check.tcp_ping('example.test', ports=ping_check.ports_for(8080))
        assert tried == [8080, 443, 80]


class TestResolverFallbacks:
    def test_hosts_file_names_resolve_when_dns_says_nxdomain(self, monkeypatch):
        monkeypatch.setattr(dns.resolver.Resolver, 'resolve',
                            _fake_resolve({('localhost', 'A'): dns.resolver.NXDOMAIN()}))
        monkeypatch.setattr(socket, 'getaddrinfo', lambda host, port: [
            (socket.AF_INET, None, None, None, ('127.0.0.1', 0))])
        result = dns_check.dns_lookup('localhost')
        assert result['records']['A'] == ['127.0.0.1']
        assert 'system resolver' in result['note']

    @pytest.mark.parametrize('ip', ['127.0.0.1', '10.1.2.3', '192.168.0.1', '::1', 'fe80::1'])
    def test_geo_skips_private_addresses(self, ip):
        result = osint.geo_asn(ip)  # no HTTP mock: a request would raise
        assert 'private' in result['error']

    @pytest.mark.parametrize('domain', ['localhost', 'site.test', 'x.invalid', 'printer.local',
                                        'example.com.example'])
    def test_whois_skips_reserved_names(self, domain, monkeypatch):
        monkeypatch.setattr(osint, 'whois_query', lambda *a, **k: pytest.fail('queried'))
        assert 'reserved' in osint.whois_lookup(domain)['error']


class TestTextOutput:
    def test_columns_are_firewall_and_manufacturer(self):
        record = buildResultRecord('https://example.test/', 'Cloudflare (Cloudflare Inc.)',
                                   'https://example.test/?x=1')
        line = getTextResults([record])[0].split()
        assert line == ['https://example.test/', 'Cloudflare', '(Cloudflare', 'Inc.)',
                        'https://example.test/?x=1']

    def test_undetected_record(self):
        line = getTextResults([buildResultRecord('https://example.test/', None, None)])[0]
        assert line.split() == ['https://example.test/', 'None', '(None)', 'None']
