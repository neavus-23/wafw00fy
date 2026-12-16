"""Tests for loading target lists from csv, json and text files."""

import sys

import pytest

from wafw00f.targets import TargetFileError, load_targets


def _write(tmp_path, name, content, encoding='utf-8'):
    path = tmp_path / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding=encoding)
    return str(path)


class TestCsvTargets:
    @pytest.mark.parametrize('column', ['url', 'URL', 'Domain', 'domain', 'host', 'Hostname',
                                        'website', 'site', 'target', 'Dominio', 'sitio', 'equipo'])
    def test_accepted_column_names(self, tmp_path, column):
        path = _write(tmp_path, 'list.csv', '%s,owner\nexample.com,ana\nexample.org,luis\n' % column)
        assert load_targets(path) == ['example.com', 'example.org']

    @pytest.mark.parametrize('delimiter', [',', ';', '\t', '|'])
    def test_delimiters(self, tmp_path, delimiter):
        text = 'name{0}domain{0}notes\nA{0}a.example.com{0}x\nB{0}b.example.com{0}y\n'.format(delimiter)
        assert load_targets(_write(tmp_path, 'list.csv', text)) == ['a.example.com', 'b.example.com']

    def test_excel_utf8_with_bom_and_semicolons(self, tmp_path):
        content = '﻿Dominio;Responsable\nexample.com;José\nejemplo.cr;Ana\n'.encode('utf-8')
        assert load_targets(_write(tmp_path, 'list.csv', content)) == ['example.com', 'ejemplo.cr']

    def test_excel_ansi_encoding(self, tmp_path):
        content = 'Dominio;Responsable\nexample.com;José Peña\n'.encode('cp1252')
        assert load_targets(_write(tmp_path, 'list.csv', content)) == ['example.com']

    def test_blank_cells_comments_and_duplicates_are_skipped(self, tmp_path):
        text = 'domain\n example.com \n\n#old.example.com\nEXAMPLE.COM\nhttps://example.org/\n,\nhttps://example.org\n'
        assert load_targets(_write(tmp_path, 'list.csv', text)) == ['example.com', 'https://example.org/']

    def test_bare_domain_and_https_url_are_the_same_target(self, tmp_path):
        text = 'domain\nexample.com\nhttps://example.com/\nhttp://example.com\n'
        assert load_targets(_write(tmp_path, 'list.csv', text)) == ['example.com', 'http://example.com']

    def test_headerless_single_column(self, tmp_path):
        assert load_targets(_write(tmp_path, 'list.csv', 'example.com\nexample.org\n')) == \
            ['example.com', 'example.org']

    def test_missing_target_column_is_explained(self, tmp_path):
        with pytest.raises(TargetFileError) as info:
            load_targets(_write(tmp_path, 'list.csv', 'name,owner\nA,ana\n'))
        assert 'domain' in str(info.value) and 'name, owner' in str(info.value)

    def test_short_rows(self, tmp_path):
        text = 'name;domain\nA;a.example.com\nB\n'
        assert load_targets(_write(tmp_path, 'list.csv', text)) == ['a.example.com']

    def test_uppercase_extension(self, tmp_path):
        assert load_targets(_write(tmp_path, 'LIST.CSV', 'url\nexample.com\n')) == ['example.com']


class TestOtherFormats:
    def test_json_objects_and_strings(self, tmp_path):
        text = '[{"url": "a.example.com"}, {"Domain": "b.example.com"}, "c.example.com"]'
        assert load_targets(_write(tmp_path, 'list.json', text)) == \
            ['a.example.com', 'b.example.com', 'c.example.com']

    def test_bad_json(self, tmp_path):
        with pytest.raises(TargetFileError):
            load_targets(_write(tmp_path, 'list.json', '[{"url": '))

    def test_text_skips_blank_lines(self, tmp_path):
        text = 'example.com\n\n  \n# comment\nexample.org\r\n'
        assert load_targets(_write(tmp_path, 'list.txt', text)) == ['example.com', 'example.org']


class TestMainInput:
    def _run(self, monkeypatch, args):
        from wafw00f.main import main
        monkeypatch.setattr(sys, 'argv', ['wafw00f'] + args)
        main()

    def test_missing_column_exits_with_message(self, tmp_path, monkeypatch, caplog):
        path = _write(tmp_path, 'list.csv', 'name\nA\n')
        with pytest.raises(SystemExit) as info:
            self._run(monkeypatch, ['-i', path])
        assert info.value.code == 1
        assert 'no target column found' in caplog.text

    def test_empty_file_exits(self, tmp_path, monkeypatch, caplog):
        path = _write(tmp_path, 'list.csv', 'domain\n\n')
        with pytest.raises(SystemExit):
            self._run(monkeypatch, ['-i', path])
        assert 'does not contain any target' in caplog.text

    def test_missing_file_exits(self, tmp_path, monkeypatch, caplog):
        with pytest.raises(SystemExit):
            self._run(monkeypatch, ['-i', str(tmp_path / 'nope.csv')])
        assert 'could not be read' in caplog.text
