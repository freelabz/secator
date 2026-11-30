"""Command.split_port_input: tools that take the host and the port separately get 'host:port' split by shape."""
import unittest
from unittest import mock

import json

from secator.output_types import Vulnerability
from secator.tasks import (
	apachetomcatscanner, beanshooter, jdwp_shellifier, nfswolf, nxc_ftp, nxc_mssql, nxc_rdp, nxc_smb, rmg, zabbix_get,
)

TASKS = [  # (task, command start with the host, port flag)
	(nxc_smb, 'nxc smb {host} ', '--port'),
	(nxc_ftp, 'nxc ftp {host} ', '--port'),
	(nxc_mssql, 'nxc mssql {host} ', '--port'),
	(nxc_rdp, 'nxc rdp {host} ', '--port'),
	(zabbix_get, 'zabbix_get -s {host} ', '-p'),
	(nfswolf, 'nfswolf scan {host} ', '--nfs-port'),
	(jdwp_shellifier, 'jdwp-shellifier -t {host} ', '-p'),
]


class TestSplitPortInput(unittest.TestCase):

	def test_host_port_is_split(self):
		cases = [('fs.corp.local:4455', 'fs.corp.local'), ('dc01:4455', 'dc01'), ('[::1]:4455', '::1')]
		with mock.patch('secator.runners._base.resolve_host', return_value=True):  # 'dc01' resolves in the worker
			for cls, cmd, flag in TASKS:
				for target, host in cases:
					with self.subTest(task=cls.__name__, target=target):
						task = cls([target])
						self.assertTrue(task.cmd.startswith(cmd.format(host=host)), task.cmd)
						self.assertIn(f'{flag} 4455', task.cmd)
						self.assertNotIn(':4455', task.cmd)
						self.assertEqual(task.full_target, target)

	def test_bare_host_keeps_default_port(self):
		for cls, cmd, flag in TASKS:
			for target in ['fs.corp.local', '2001:db8::1']:
				with self.subTest(task=cls.__name__, target=target):
					task = cls([target])
					self.assertTrue(task.cmd.startswith(cmd.format(host=target)), task.cmd)
					self.assertEqual(task.inputs, [target])
					self.assertNotIn(f'{flag} 4455', task.cmd)

	def test_parent_runner_untouched(self):
		for cls, _, flag in TASKS:
			with self.subTest(task=cls.__name__):
				task = cls(['a.corp.local:4455', 'b.corp.local:4455'])
				self.assertEqual(task.inputs, ['a.corp.local:4455', 'b.corp.local:4455'])
				self.assertNotIn(f'{flag} 4455', task.cmd)

	def test_no_input_left(self):
		for cls, _, _ in TASKS:
			with self.subTest(task=cls.__name__):
				self.assertEqual(cls(['http://a.corp.local:4455']).inputs, [])  # dropped by input validation

	def test_apachetomcatscanner_port_flag(self):
		with mock.patch('secator.runners._base.resolve_host', return_value=True):
			for target, host in [('fs.corp.local:8443', 'fs.corp.local'), ('dc01:8443', 'dc01'), ('[::1]:8443', '::1')]:
				with self.subTest(target=target):
					task = apachetomcatscanner([target])
					self.assertEqual(task.inputs, [host])
					self.assertIn(' -tp 8443', task.cmd)
		for target in ['fs.corp.local', '2001:db8::1', 'http://fs.corp.local:8443']:
			with self.subTest(target=target):
				task = apachetomcatscanner([target])
				self.assertEqual(task.inputs, [target])
				self.assertNotIn(' -tp ', task.cmd)

	def test_host_and_port_as_two_words(self):
		cases = [('jmx.corp.local:9010', 'jmx.corp.local 9010'), ('10.0.0.1:9010', '10.0.0.1 9010'),
			('dc01:9010', 'dc01 9010'), ('[::1]:9010', '::1 9010'), ('jmx.corp.local', 'jmx.corp.local 1099')]
		with mock.patch('secator.runners._base.resolve_host', return_value=True):
			for cls in (beanshooter, rmg):
				for target, args in cases:
					with self.subTest(task=cls.__name__, target=target):
						self.assertTrue(cls([target]).cmd.startswith(f'{cls.cmd} enum {args}'))

	def test_findings_report_the_given_port(self):
		with mock.patch('secator.runners._base.resolve_host', return_value=True):
			for target in ['jdwp.corp.local:9000', 'dc01:9000']:
				with self.subTest(target=target):
					self.assertEqual(jdwp_shellifier([target])._matched_at, target)
			self.assertEqual(jdwp_shellifier(['jdwp.corp.local'])._matched_at, 'jdwp.corp.local:8000')
			task = nfswolf(['nfs.corp.local:2050'])
			export = {'path': '/srv', 'allowed': [], 'handle': None}
			host = {'ip': '10.0.0.1', 'hostname': 'nfs.corp.local', 'os_guess': None, 'portmap': {}, 'rpc_services': []}
			host['exports'] = {'3': [export]}
			with open(task.output_path, 'w') as f:
				json.dump({'hosts': [host]}, f)
			vulns = [r for r in task.on_cmd_done(task) if isinstance(r, Vulnerability)]
			self.assertEqual([v.matched_at for v in vulns], ['nfs.corp.local:2050'])


if __name__ == '__main__':
	unittest.main()
