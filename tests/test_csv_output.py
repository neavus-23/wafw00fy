"""Tests for the CSV report of scan results.

The report has exactly one row per scanned target with the WAF result and the
reconnaissance checks, separated by ';' and saved as UTF-8 with BOM so it
opens directly in a Spanish locale Excel.
"""

import csv
import io
import random
import sys
import urllib.parse

import pytest
from requests.adapters import HTTPAdapter
from requests.models import Response
from requests.structures import CaseInsensitiveDict

from wafw00f.main import buildResultRecord, main as wafw00f_main
from wafw00f.report import (BASE_COLUMNS, END_COLUMNS, RECON_COLUMNS, build_rows,
                            safe_cell)


DETECTED_TARGET = 'https://waf-a.test/'
SECOND_DETECTED_TARGET = 'https://waf-c.test/'
# A comma and a semicolon in the path force the writer to quote the url cell.
COMMA_PLAIN_TARGET = 'http://plain-b.test/a,b;c'
UNICODE_DETECTED_TARGET = 'https://waf-a.test/päth,ü/'
UNICODE_PLAIN_TARGET = 'http://plain-b.test/naïve,ok/'
DOWN_TARGET = 'https://down-d.test/'

FULL_HEADER = list(BASE_COLUMNS) + list(RECON_COLUMNS) + list(END_COLUMNS)
NO_RECON_HEADER = list(BASE_COLUMNS) + list(END_COLUMNS)
RANDOM_SEED = 20261107

CSV_OUTPUTS = [
    pytest.param(['-o', '{output}'], False, '.csv', id='csv-extension'),
    pytest.param(['-o', '-', '-f', 'csv'], True, None, id='stdout-explicit-csv'),
    pytest.param(['-o', '{output}', '-f', 'csv'], False, '.txt', id='forced-csv-other-extension'),
]


def _fake_response(request):
    """Build a real response object for one of the canned sites."""
    hostname = urllib.parse.urlsplit(request.url).hostname or ''
    if hostname.startswith('down-'):
        import requests
        raise requests.exceptions.ConnectionError('Connection refused')
    headers = {'Content-Type': 'text/html'}
    if hostname.startswith('waf-'):
        headers['Server'] = 'cloudflare'
    response = Response()
    response.url = request.url
    response.status_code = 200
    response.reason = 'OK'
    response.encoding = 'utf-8'
    response.headers = CaseInsensitiveDict(headers)
    response._content = b'<html><body>ok</body></html>'
    response._content_consumed = True
    response.raw = None
    return response


@pytest.fixture
def export_transport(monkeypatch):
    """Answer the scan locally at the single HTTP transport entry point."""
    sent_urls = []

    def send(adapter, request, **kwargs):
        sent_urls.append(request.url)
        return _fake_response(request)

    monkeypatch.setattr(HTTPAdapter, 'send', send)
    return sent_urls


def _run_export(args, monkeypatch, stdout=None):
    """Run main() and always hand the global state back untouched."""
    monkeypatch.setattr(sys, 'argv', ['wafw00f'] + list(args))
    random_state = random.getstate()
    original_stdout = sys.stdout
    if stdout is not None:
        monkeypatch.setattr(sys, '__stdout__', stdout)
        monkeypatch.setattr(sys, 'stdout', stdout)
    random.seed(RANDOM_SEED)
    try:
        wafw00f_main()
    finally:
        sys.stdout = original_stdout
        random.setstate(random_state)
    assert sys.stdout is original_stdout


def _parse(text):
    return list(csv.DictReader(io.StringIO(text, newline=''), delimiter=';'))


def _export(tmp_path, monkeypatch, output_args, to_stdout, suffix, targets):
    report_path = str(tmp_path / 'report') + (suffix or '')
    stdout = io.StringIO() if to_stdout else None
    args = [arg.format(output=report_path) for arg in output_args]
    _run_export(args + targets, monkeypatch, stdout=stdout)
    if to_stdout:
        return stdout.getvalue()
    with open(report_path, 'rb') as handle:
        raw = handle.read()
    assert raw.startswith(b'\xef\xbb\xbf'), 'files carry a UTF-8 BOM for Excel'
    return raw.decode('utf-8-sig')


def _assert_row(row, target):
    assert row['Target'] == target
    assert row['Site Status'] == 'Up'
    if '//waf-' in target:
        assert row['WAF Detected'] == 'Yes'
        assert row['WAF'] == 'Cloudflare'
        assert row['Manufacturer'] == 'Cloudflare Inc.'
        assert row['Detection Method'] == 'Signature'
        assert row['Trigger URL'].startswith(target.rstrip('/'))
        assert 'XSS' in row['Trigger URL']
    else:
        assert row['WAF Detected'] == 'No'
        assert row['WAF'] == ''
        assert row['Manufacturer'] == ''
        assert row['Detection Method'] == ''
        assert row['Trigger URL'] == ''


class TestCsvReport:
    @pytest.mark.parametrize('output_args, to_stdout, suffix', CSV_OUTPUTS)
    @pytest.mark.parametrize('targets', [
        pytest.param([DETECTED_TARGET, COMMA_PLAIN_TARGET], id='detected-first'),
        pytest.param([COMMA_PLAIN_TARGET, DETECTED_TARGET], id='undetected-first'),
    ])
    def test_one_row_per_target_with_every_column(
        self, tmp_path, monkeypatch, export_transport, output_args, to_stdout, suffix, targets
    ):
        text = _export(tmp_path, monkeypatch, output_args, to_stdout, suffix, targets)
        assert text.splitlines()[0] == ';'.join(FULL_HEADER)
        assert '\r\n' in text
        rows = _parse(text)
        assert len(rows) == len(targets)
        for row, target in zip(rows, targets):
            assert list(row) == FULL_HEADER
            _assert_row(row, target)
        assert '"%s"' % COMMA_PLAIN_TARGET in text
        assert export_transport

    def test_recon_cells(self, tmp_path, monkeypatch, export_transport):
        text = _export(tmp_path, monkeypatch, ['-o', '{output}'], False, '.csv', [DETECTED_TARGET])
        row = _parse(text)[0]
        assert row['IP Address'] == '192.0.2.10'
        assert row['Ping Reachable'] == 'Yes'
        assert row['Ping Method'] == 'TCP:443'
        assert row['Ping Avg (ms)'] == '1'
        assert row['HTTP Status'] == '301 Moved Permanently'
        assert row['HTTPS Status'] == '200 OK'
        assert row['HTTP to HTTPS Redirect'] == 'Yes'
        assert row['TLS Valid'] == 'Yes'
        assert row['TLS Issuer'] == 'Test CA'
        assert row['TLS Valid Until'] == '2030-01-15'
        assert row['Registrar'] == 'Test Registrar'
        assert row['Domain Expires'] == '2030-01-01'
        assert row['Server'] == 'test'
        assert row['Security Headers Missing'] == 'Permissions-Policy'
        assert row['Country'] == 'Costa Rica'
        assert row['ASN'] == 'AS64496 Test'
        assert row['Check Errors'] == ''
        assert row['Skipped Checks'] == ''
        assert row['Scanned At (UTC)']

    def test_same_kind_records(self, tmp_path, monkeypatch, export_transport):
        targets = [DETECTED_TARGET, SECOND_DETECTED_TARGET]
        rows = _parse(_export(tmp_path, monkeypatch, ['-o', '{output}'], False, '.csv', targets))
        assert [row['Target'] for row in rows] == targets
        for row, target in zip(rows, targets):
            _assert_row(row, target)

    @pytest.mark.parametrize('targets', [
        pytest.param([UNICODE_DETECTED_TARGET, UNICODE_PLAIN_TARGET], id='detected-first'),
        pytest.param([UNICODE_PLAIN_TARGET, UNICODE_DETECTED_TARGET], id='undetected-first'),
    ])
    @pytest.mark.parametrize('output_args, to_stdout, suffix', CSV_OUTPUTS)
    def test_unicode_survives(self, tmp_path, monkeypatch, export_transport, targets,
                              output_args, to_stdout, suffix):
        text = _export(tmp_path, monkeypatch, output_args, to_stdout, suffix, targets)
        rows = _parse(text)
        for row, target in zip(rows, targets):
            _assert_row(row, target)

    def test_stdout_has_no_bom(self, tmp_path, monkeypatch, export_transport):
        text = _export(tmp_path, monkeypatch, ['-o', '-', '-f', 'csv'], True, None, [DETECTED_TARGET])
        assert not text.startswith('﻿')

    def test_without_recon_columns(self, tmp_path, monkeypatch, export_transport):
        text = _export(tmp_path, monkeypatch, ['--no-recon', '-o', '{output}'], False, '.csv',
                       [DETECTED_TARGET, COMMA_PLAIN_TARGET])
        rows = _parse(text)
        assert list(rows[0]) == NO_RECON_HEADER
        _assert_row(rows[0], DETECTED_TARGET)
        _assert_row(rows[1], COMMA_PLAIN_TARGET)

    @pytest.mark.parametrize('extra', [[], ['--no-recon']])
    def test_down_site_still_has_a_row(self, tmp_path, monkeypatch, export_transport, extra):
        targets = [DOWN_TARGET, DETECTED_TARGET]
        rows = _parse(_export(tmp_path, monkeypatch, extra + ['-o', '{output}'], False, '.csv',
                              targets))
        assert [row['Target'] for row in rows] == targets
        assert rows[0]['Site Status'] == 'Down'
        assert rows[0]['WAF Detected'] == 'Unknown'
        _assert_row(rows[1], DETECTED_TARGET)

    def test_findall_keeps_one_row_per_target(self, tmp_path, monkeypatch, export_transport):
        rows = _parse(_export(tmp_path, monkeypatch, ['-a', '-o', '{output}'], False, '.csv',
                              [DETECTED_TARGET]))
        assert len(rows) == 1
        assert rows[0]['WAF Detected'] == 'Yes'
        assert 'Cloudflare' in rows[0]['WAF']


class TestBuildRows:
    def test_multiple_wafs_and_generic_are_merged(self):
        records = [
            buildResultRecord('https://x.test/', 'Cloudflare (Cloudflare Inc.)', 'https://x.test/?a'),
            buildResultRecord('https://x.test/', 'Imperva (Imperva Inc.)', 'https://x.test/?a'),
            buildResultRecord('https://x.test/', None, None),
        ]
        header, rows = build_rows(records)
        assert len(rows) == 1
        row = dict(zip(header, rows[0]))
        assert row['WAF'] == 'Cloudflare; Imperva'
        assert row['Manufacturer'] == 'Cloudflare Inc.; Imperva Inc.'
        assert row['Detection Method'] == 'Signature'

    def test_generic_detection_reason(self):
        records = [buildResultRecord('https://x.test/', 'generic', 'https://x.test/../etc')]
        header, rows = build_rows(records, {'https://x.test/': {'reason': 'Blocked with 403'}})
        row = dict(zip(header, rows[0]))
        assert row['WAF'] == 'Generic'
        assert row['Detection Method'] == 'Generic (behavioural)'
        assert row['Detection Reason'] == 'Blocked with 403'

    def test_recon_errors_are_collected(self):
        recon = {'host': 'x.test', 'dns': {'error': 'NXDOMAIN'}, 'ping': {'error': 'timeout'},
                 'http': {'http': {'error': 'connection refused'}, 'https': {'status': 200,
                          'reason': 'OK'}, 'http_to_https': None},
                 'tls': {}, 'whois': {}, 'technologies': {}, 'geo': {}}
        header, rows = build_rows([buildResultRecord('https://x.test/', None, None, recon)])
        row = dict(zip(header, rows[0]))
        assert row['Check Errors'] == 'DNS: NXDOMAIN | Ping: timeout | HTTP: connection refused'
        assert row['HTTP Status'] == 'Error: connection refused'
        assert row['HTTP to HTTPS Redirect'] == 'Unknown'

    @pytest.mark.parametrize('value, expected', [
        ('=HYPERLINK("http://evil")', '\'=HYPERLINK("http://evil")'),
        ('+cmd', "'+cmd"), ('-1+1', "'-1+1"), ('@SUM(A1)', "'@SUM(A1)"),
        ('nginx', 'nginx'), (-5, -5), ('', ''),
    ])
    def test_formula_injection_is_neutralised(self, value, expected):
        assert safe_cell(value) == expected

    def test_skipped_checks_are_not_errors(self):
        recon = {'host': '10.0.0.1', 'whois': {'skipped': 'target is an IP address'},
                 'geo': {'skipped': 'private or reserved IP address: not looked up'}}
        header, rows = build_rows([buildResultRecord('https://10.0.0.1/', None, None, recon)])
        row = dict(zip(header, rows[0]))
        assert row['Check Errors'] == ''
        assert row['Skipped Checks'] == ('WHOIS: target is an IP address | '
                                         'Geo/ASN: private or reserved IP address: not looked up')

    def test_cells_stay_on_one_line(self):
        records = [buildResultRecord('https://x.test/', 'generic', 'https://x.test/?a')]
        header, rows = build_rows(records, {'https://x.test/': {
            'reason': 'Different code.\nNormal response code is "200"'}})
        assert dict(zip(header, rows[0]))['Detection Reason'] == \
            'Different code. Normal response code is "200"'

    def test_hostile_server_header_is_escaped(self):
        recon = {'host': 'x.test', 'technologies': {'headers': {'Server': '=1+1'}}}
        header, rows = build_rows([buildResultRecord('https://x.test/', None, None, recon)])
        assert dict(zip(header, rows[0]))['Server'] == "'=1+1"
