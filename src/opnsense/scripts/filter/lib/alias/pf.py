"""
    Copyright (c) 2023 Ad Schellevis <ad@opnsense.org>
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

"""

import array
import fcntl
import ipaddress
import os
import re
import socket
import struct
import subprocess


# FreeBSD 15 amd64, <net/pfvar.h> and <sys/ioccom.h>. DIOCRGETADDRS is
# read-only. Keep all writes in pfctl, including repair of a missing table.
# pfr_table: anchor[1024], name[32], flags, feedback and padding.
# pfioc_table: table, buffer, element size, count, six unused fields.
_PFIOC_TABLE = struct.Struct('@1024x32s8xPii24x')
_PFR_ADDR = struct.Struct('=16sBBBB')
_DIOCRGETADDRS = 0xc0000000 | (_PFIOC_TABLE.size << 16) | (ord('D') << 8) | 70


def _table_matches(fd, name, networks):
    # Compare the complete address set. An equal count can hide stale
    # prefixes or negated entries. Never allocate from a kernel-reported size.
    expected = set()
    for prefix in networks:
        network = ipaddress.ip_network(prefix)
        family = socket.AF_INET if network.version == 4 else socket.AF_INET6
        expected.add(_PFR_ADDR.pack(network.network_address.packed, family, network.prefixlen, 0, 0))
    if not expected or len(expected) > 1024:
        return False

    addresses = array.array('B', bytes(len(expected) * _PFR_ADDR.size))
    request = bytearray(_PFIOC_TABLE.pack(name.encode('ascii'), addresses.buffer_info()[0],
                                         _PFR_ADDR.size, len(expected)))
    fcntl.ioctl(fd, _DIOCRGETADDRS, request)
    # When the table grew, PF only reports the required length.
    if _PFIOC_TABLE.unpack(request)[-1] != len(expected):
        return False
    return {addresses[i:i + _PFR_ADDR.size].tobytes()
            for i in range(0, len(addresses), _PFR_ADDR.size)} == expected


class PF:

    @staticmethod
    def matching_networks(interfaces):
        """Return only interface tables proven current during this quick pass."""
        system = os.uname()
        if (system.sysname != 'FreeBSD' or system.machine != 'amd64' or
                not system.release.startswith('15.') or struct.calcsize('P') != 8):
            return set()

        # Let the same pfctl parser expand :network for all interfaces in a
        # single dry run. Never interpolate table names or arbitrary PF syntax.
        names = [name for name, device in interfaces.items()
                 if re.fullmatch(r'[A-Za-z0-9_]{1,31}', name or '') and
                 re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,14}', device or '')]
        if not names:
            return set()
        rules = ''.join('table <ifnet%d> { %s:network }\n' % (index, interfaces[name])
                        for index, name in enumerate(names))
        matches = set()
        try:
            proc = subprocess.run(['/sbin/pfctl', '-nvf', '-'], input=rules, text=True, capture_output=True)
            lines = proc.stdout.splitlines()
            if proc.returncode or len(lines) != len(names):
                return set()
            with open('/dev/pf', 'rb', buffering=0) as pf:
                for index, (name, line) in enumerate(zip(names, lines)):
                    row = re.fullmatch(r'table <ifnet%d> \{ (.+) \}' % index, line)
                    if row is None:
                        continue
                    try:
                        if _table_matches(pf.fileno(), name, row[1].split()):
                            matches.add(name)
                    except (OSError, ValueError, OverflowError):
                        # Missing table, unsupported ioctl or unexpected address.
                        continue
        except (OSError, ValueError):
            return set()
        return matches

    @staticmethod
    def list_tables():
        current_table = None
        current_info = {}
        for line in subprocess.run(['/sbin/pfctl', '-vvsT'], capture_output=True, text=True).stdout.strip().split('\n'):
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            elif line.startswith("\t"):
                if parts[0] == 'Addresses:' and parts[1].isdigit():
                    current_info['addresses'] = int(parts[1])
            else:
                if current_table is not None:
                    yield current_table, current_info
                current_table  = parts[1]
                current_info = {}

        if current_table is not None:
            yield current_table, current_info

    @staticmethod
    def list_table(table_name):
        pfctl_cmd = ['/sbin/pfctl', '-t', table_name, '-T', 'show']
        for line in subprocess.run(pfctl_cmd, capture_output=True, text=True).stdout.split('\n'):
            # split('\n') on an empty string will return an empty string, we need to make sure to suppress these
            tmp = line.strip()
            if len(tmp) > 0:
                yield tmp

    @staticmethod
    def flush_network(table_name, ifname):
        subprocess.run(['/sbin/pfctl', '-t', table_name, '-T', 'replace', '%s:network' % ifname], capture_output=True)

    @staticmethod
    def flush(table_name):
        subprocess.run(['/sbin/pfctl', '-t', table_name, '-T', 'flush'], capture_output=True)

    @staticmethod
    def replace(table_name, filename):
        sp = subprocess.run(
            ['/sbin/pfctl', '-t', table_name, '-T', 'replace', '-f', filename],
            capture_output=True,
            text=True
        )
        return sp.stderr.strip()

    @staticmethod
    def remove(table_name):
        subprocess.run(['/sbin/pfctl', '-t', table_name, '-T', 'kill'], capture_output=True)
