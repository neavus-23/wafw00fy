#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

HTTP and HTTPS status of a host.
'''

import time
from copy import copy
from urllib.parse import urljoin, urlparse

import requests

from wafw00f.lib.evillib import MAX_RESPONSE_SIZE, def_headers

MAX_REDIRECTS = 5


def _read_limited(resp, timeout):
    chunks, size, start = [], 0, time.time()
    for chunk in resp.iter_content(chunk_size=8192):
        chunks.append(chunk)
        size += len(chunk)
        if size >= MAX_RESPONSE_SIZE or time.time() - start > timeout:
            break
    resp._content = b''.join(chunks)  # pylint: disable=protected-access
    return resp


def fetch(url, timeout=7, headers=None, proxies=None):
    '''Single GET without following redirects; body limited to MAX_RESPONSE_SIZE.'''
    resp = requests.get(url, headers=headers or copy(def_headers), proxies=proxies or None,
                        timeout=timeout, allow_redirects=False, verify=False, stream=True)
    return _read_limited(resp, timeout)


def check_scheme(scheme, host, path='/', timeout=7, headers=None, proxies=None):
    url = '%s://%s%s' % (scheme, host, path or '/')
    result = {'url': url, 'status': None, 'reason': None, 'redirects': [],
              'final_url': None, 'response_time_ms': None}
    start = time.time()
    try:
        resp = fetch(url, timeout, headers, proxies)
        result['response_time_ms'] = round((time.time() - start) * 1000, 2)
        result['status'] = resp.status_code
        result['reason'] = resp.reason
        current, final = url, resp
        for _ in range(MAX_REDIRECTS):
            location = final.headers.get('Location')
            if not final.is_redirect or not location:
                break
            current = urljoin(current, location)
            result['redirects'].append({'status': final.status_code, 'location': current})
            final = fetch(current, timeout, headers, proxies)
        result['final_url'] = current
        result['final_status'] = final.status_code
        result['_response'] = final
    except requests.exceptions.SSLError as exc:
        result['error'] = 'SSL error: %s' % exc
    except requests.exceptions.Timeout:
        result['error'] = 'timeout after %ss' % timeout
    except requests.exceptions.ConnectionError as exc:
        result['error'] = 'connection error: %s' % exc
    except requests.exceptions.RequestException as exc:
        result['error'] = str(exc)
    return result


def http_status(host, path='/', timeout=7, headers=None, proxies=None):
    '''Return the status of both http:// and https:// for *host*.'''
    http = check_scheme('http', host, path, timeout, headers, proxies)
    https = check_scheme('https', host, path, timeout, headers, proxies)
    final = http.get('final_url') or ''
    return {
        'http': http,
        'https': https,
        'http_to_https': urlparse(final).scheme == 'https',
    }
