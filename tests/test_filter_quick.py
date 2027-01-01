"""Run with python3 -B tests/test_filter_quick.py, without root or a live PF."""
import array
import io
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch, mock_open
import xml.etree.cElementTree as ET

FILTER = Path(__file__).resolve().parents[1] / 'src/opnsense/scripts/filter'
sys.path.insert(0, str(FILTER))
from lib.alias import pf
from lib.alias.pf import PF


class QuickNetworks(unittest.TestCase):
    def setUp(self):
        def replace(target, **options):
            mock = patch(target, **options)
            self.addCleanup(mock.stop)
            return mock.start()

        self.uname = replace('os.uname', return_value=SimpleNamespace(
            sysname='FreeBSD', machine='amd64', release='15.1-RELEASE-p1'))
        self.expand = replace('subprocess.run')
        self.expand.return_value = SimpleNamespace(returncode=0, stdout='table <ifnet0> { 192.0.2.0/24 }\n')
        self.device = replace('lib.alias.pf.open', create=True, new_callable=mock_open)
        self.device.return_value.fileno.return_value = 41
        allocate = array.array

        def capture(*args):
            self.buffer = allocate(*args)
            return self.buffer

        replace('array.array', side_effect=capture)
        self.read = replace('fcntl.ioctl')
        self.interfaces = {'__lan_network': 'vlan1'}

    def test_exact_addresses(self):
        def read_table(fd, command, request):
            self.assertEqual((fd, command), (41, 0xc4504446))
            name, address, size, count = pf._PFIOC_TABLE.unpack(request)
            self.assertEqual((name.rstrip(b'\0'), size, count), (b'__lan_network', 20, 2))
            records = pf._PFR_ADDR.pack(socket.inet_pton(socket.AF_INET6, '2001:db8::'),
                                        socket.AF_INET6, 64, 0, 0)
            records += pf._PFR_ADDR.pack(socket.inet_aton('192.0.2.0'), socket.AF_INET, 24, 0, 0)
            self.assertEqual(address, self.buffer.buffer_info()[0])
            memoryview(self.buffer)[:] = records

        self.read.side_effect = read_table
        for ip, matches in [('192.0.2.0/24', True), ('192.0.2.0/25', False), ('198.51.100.0/24', False)]:
            with self.subTest(ip=ip):
                self.expand.return_value.stdout = 'table <ifnet0> { %s 2001:db8::/64 %s }\n' % (ip, ip)
                self.assertEqual(PF.matching_networks(self.interfaces), set(self.interfaces) if matches else set())
        self.device.assert_called_with('/dev/pf', 'rb', buffering=0)
        self.expand.assert_called_with(['/sbin/pfctl', '-nvf', '-'], input='table <ifnet0> { vlan1:network }\n',
                                       text=True, capture_output=True)

    def test_missing_empty_grown_or_negated(self):
        def read_table(fd, command, request):
            name, address, size, _ = pf._PFIOC_TABLE.unpack(request)
            pf._PFIOC_TABLE.pack_into(request, 0, name, address, size, count)
            if count == 1:
                row = pf._PFR_ADDR.pack(socket.inet_aton('192.0.2.0'), socket.AF_INET, 24, 1, 0)
                memoryview(self.buffer)[:] = row

        self.read.side_effect = read_table
        for count in (0, 1, 2):
            self.assertEqual(PF.matching_networks(self.interfaces), set())
        self.read.side_effect = OSError('table unavailable')
        self.assertEqual(PF.matching_networks(self.interfaces), set())

    def test_fallback(self):
        for result, output in [(1, 'table <ifnet0> { 192.0.2.0/24 }\n'), (0, ''), (0, 'noise'),
                               (0, 'table <ifnet1> { 192.0.2.0/24 }'), (0, 'table <ifnet0> { invalid }')]:
            self.expand.return_value = SimpleNamespace(returncode=result, stdout=output)
            self.assertEqual(PF.matching_networks(self.interfaces), set())
        self.read.assert_not_called()
        self.device.side_effect = PermissionError('PF not accessible')
        self.expand.return_value.stdout = 'table <ifnet0> { 192.0.2.0/24 }'
        self.assertEqual(PF.matching_networks(self.interfaces), set())
        self.expand.reset_mock()
        self.assertEqual(PF.matching_networks({'__lan_network': 'vlan1 }\npass all\n#'}), set())
        self.assertEqual(PF.matching_networks({'a'*32: 'vlan1'}), set())
        self.uname.return_value.release = '16.0'
        self.assertEqual(PF.matching_networks(self.interfaces), set())
        self.expand.assert_not_called()


class UpdateTables(unittest.TestCase):
    def run_update(self, args, current):
        tree = ET.Element('tabledef')
        for i in range(44):
            table = ET.SubElement(tree, 'table')
            ET.SubElement(table, 'name').text = '__opt%d_network' % i
            ET.SubElement(table, 'type').text = 'interface_net'
            ET.SubElement(table, 'interface').text = 'vlan%d' % i
            ET.SubElement(table, 'ttl').text = '1'
        script = str(FILTER / 'update_tables.py')
        with (
            patch.object(sys, 'argv', [script] + args),
            patch.object(ET, 'ElementTree', return_value=tree),
            patch('os.path.isdir', return_value=True),
            patch('os.path.isfile', side_effect=lambda path: path == '/usr/local/share/GeoIP/alias.stats'),
            patch('glob.glob', return_value=[]),
            patch.object(PF, 'list_tables', return_value=[]),
            patch.object(PF, 'matching_networks', return_value=current) as match,
            patch.object(PF, 'flush_network') as refresh,
            redirect_stdout(io.StringIO())
        ):
            runpy.run_path(script, run_name='__main__')
        return match, refresh

    def test_quick(self):
        current = {'__opt%d_network' % i for i in range(44)}
        match, refresh = self.run_update(['--quick'], current)
        match.assert_called_once()
        self.assertEqual(len(match.call_args.args[0]), 44)
        refresh.assert_not_called()
        _, refresh = self.run_update(['--quick'], current - {'__opt8_network'})
        refresh.assert_called_once_with('__opt8_network', 'vlan8')
        _, refresh = self.run_update(['--quick'], set())
        self.assertEqual(refresh.call_count, 44)

    def test_full_and_targeted(self):
        match, refresh = self.run_update([], set())
        match.assert_not_called()
        self.assertEqual(refresh.call_count, 44)
        match, refresh = self.run_update(['--quick', '--aliases', '__opt3_network'], set())
        match.assert_not_called()
        refresh.assert_called_once_with('__opt3_network', 'vlan3')

    def test_no_optional_imports_on_idle_pass(self):
        subprocess.run([sys.executable, '-ISB', '-c',
                        'import sys; sys.path.insert(0, sys.argv[1]); from lib.alias import AliasParser; '
                        'assert not {"lib.alias.geoip", "lib.alias.base", "lib.alias.uri", "dns", "asyncio"}.intersection(sys.modules)',
                        str(FILTER)], check=True)


if __name__ == '__main__':
    unittest.main()
