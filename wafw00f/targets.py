#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

Loading of target lists from csv, json or text files.
'''

import csv
import io
import json

# Accepted names for the column that holds the domain or URL (case insensitive).
TARGET_COLUMNS = ('url', 'domain', 'host', 'hostname', 'website', 'site', 'target',
                  'dominio', 'sitio', 'equipo')
CSV_DELIMITERS = ',;\t|'


class TargetFileError(Exception):
    '''Raised when a target file cannot be used.'''


def read_text(path):
    '''Read *path* as UTF-8 (with or without BOM), falling back to Windows-1252.

    Excel saves "CSV UTF-8" with a BOM and plain "CSV" in the ANSI code page.
    '''
    with open(path, 'rb') as handle:
        data = handle.read()
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        return data.decode('cp1252')


def clean_targets(values):
    '''Strip blanks, skip empty cells and # comments, drop duplicates (keeping order).'''
    seen, targets = set(), []
    for value in values:
        value = (value or '').strip()
        if not value or value.startswith('#'):
            continue
        key = value.lower().rstrip('/')
        if not key.startswith(('http://', 'https://')):
            key = 'https://' + key  # main() scans bare domains over https
        if key in seen:
            continue
        seen.add(key)
        targets.append(value)
    return targets


def _detect_delimiter(text):
    sample = '\n'.join(text.splitlines()[:20])
    try:
        return csv.Sniffer().sniff(sample, delimiters=CSV_DELIMITERS).delimiter
    except csv.Error:
        # One column files (or ambiguous samples): pick the most common candidate.
        counts = {d: sample.count(d) for d in CSV_DELIMITERS}
        best = max(counts, key=counts.get)
        return best if counts[best] else ','


def _looks_like_target(value):
    value = value.strip()
    return '.' in value or value.lower().startswith(('http://', 'https://'))


def parse_csv(text):
    '''Return the targets of a csv document.

    The target column is found by name (see TARGET_COLUMNS). A file whose first
    row is already a domain (no header) is read from its first column.
    '''
    rows = list(csv.reader(io.StringIO(text), delimiter=_detect_delimiter(text)))
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not rows:
        return []
    header = [cell.strip().lower() for cell in rows[0]]
    for name in TARGET_COLUMNS:
        if name in header:
            index = header.index(name)
            return clean_targets(row[index] if index < len(row) else '' for row in rows[1:])
    if _looks_like_target(rows[0][0]):
        return clean_targets(row[0] for row in rows)
    raise TargetFileError(
        'no target column found. Name the column with the domains one of: %s '
        '(found: %s)' % (', '.join(TARGET_COLUMNS), ', '.join(rows[0])))


def parse_json(text):
    try:
        data = json.loads(text)
    except json.decoder.JSONDecodeError as exc:
        raise TargetFileError('the file does not contain well-formed JSON') from exc
    values = []
    for item in data:
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, dict):
            lowered = {str(k).lower(): v for k, v in item.items()}
            values.append(next((lowered[n] for n in TARGET_COLUMNS if n in lowered), ''))
    return clean_targets(values)


def load_targets(path):
    '''Load the targets listed in *path* (csv, json or one target per line).'''
    text = read_text(path)
    lower = path.lower()
    if lower.endswith('.json'):
        return parse_json(text)
    if lower.endswith('.csv'):
        return parse_csv(text)
    return clean_targets(text.splitlines())
