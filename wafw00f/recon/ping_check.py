#!/usr/bin/env python3
'''
Copyright (C) 2026, WAFW00F Developers.
See the LICENSE file for copying permission.

Reachability check: ICMP ping with a TCP connect fallback.
'''

import re
import shutil
import socket
import subprocess
import sys
import time

from wafw00f.recon.http_check import short_error

LOSS_RE = re.compile(r'(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss', re.I)
# Linux/macOS: rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms
UNIX_RTT_RE = re.compile(r'=\s*([\d.]+)/([\d.]+)/([\d.]+)')
# Windows: Minimum = 1ms, Maximum = 3ms, Average = 2ms
WIN_RTT_RE = re.compile(r'Minimum = (\d+)ms, Maximum = (\d+)ms, Average = (\d+)ms', re.I)


def _ping_command(host, count, timeout):
    if sys.platform.startswith('win'):
        return ['ping', '-n', str(count), '-w', str(int(timeout * 1000)), host]
    return ['ping', '-c', str(count), '-W', str(int(timeout)), host]


def parse_ping_output(output):
    '''Extract packet loss and rtt statistics from the output of ping.'''
    parsed = {'packet_loss': None, 'rtt_ms': None}
    loss = LOSS_RE.search(output)
    if loss:
        parsed['packet_loss'] = float(loss.group(1))
    rtt = UNIX_RTT_RE.search(output)
    if rtt:
        parsed['rtt_ms'] = {'min': float(rtt.group(1)), 'avg': float(rtt.group(2)),
                            'max': float(rtt.group(3))}
    else:
        rtt = WIN_RTT_RE.search(output)
        if rtt:
            parsed['rtt_ms'] = {'min': float(rtt.group(1)), 'avg': float(rtt.group(3)),
                                'max': float(rtt.group(2))}
    return parsed


def icmp_ping(host, count=3, timeout=7):
    if shutil.which('ping') is None:
        return {'method': 'icmp', 'alive': False, 'error': 'ping binary not available'}
    try:
        proc = subprocess.run(_ping_command(host, count, timeout), capture_output=True,
                              text=True, timeout=timeout * count + 2, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {'method': 'icmp', 'alive': False, 'error': str(exc)}
    output = proc.stdout + proc.stderr
    result = {'method': 'icmp'}
    result.update(parse_ping_output(output))
    result['alive'] = proc.returncode == 0 and result['packet_loss'] != 100.0
    if not result['alive'] and result['packet_loss'] is None:
        result['error'] = output.strip().splitlines()[-1] if output.strip() else 'ping failed'
    return result


def ports_for(port=None):
    '''TCP ports to probe: the explicit target port first, then 443 and 80.'''
    ports = [port] if port else []
    return ports + [p for p in (443, 80) if p not in ports]


def tcp_ping(host, ports=(443, 80), timeout=7):
    errors = []
    for port in ports:
        start = time.time()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                elapsed = round((time.time() - start) * 1000, 2)
            return {'method': 'tcp', 'alive': True, 'port': port,
                    'rtt_ms': {'min': elapsed, 'avg': elapsed, 'max': elapsed},
                    'packet_loss': 0.0}
        except OSError as exc:
            errors.append('%s: %s' % (port, short_error(exc)))
    return {'method': 'tcp', 'alive': False, 'rtt_ms': None, 'packet_loss': 100.0,
            'error': '; '.join(errors)}


def ping(host, timeout=7, count=3, port=None):
    '''Ping *host* via ICMP; fall back to a TCP connect if that fails.'''
    result = icmp_ping(host, count=count, timeout=timeout)
    if result['alive']:
        return result
    fallback = tcp_ping(host, ports=ports_for(port), timeout=timeout)
    fallback['icmp_error'] = result.get('error') or 'no ICMP reply (possibly filtered)'
    return fallback
