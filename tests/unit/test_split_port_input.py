"""Command.split_port_input: tools that take the host and the port separately get 'host:port' split by shape."""
import unittest
from unittest import mock

from secator.tasks import (
	apachetomcatscanner, jdwp_shellifier, nfswolf, nxc_ftp, nxc_mssql, nxc_rdp, nxc_smb, zabbix_get,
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
		cases = [('fs.corp.local:4455', 'fs.corp.local'), ('dc01:4455', 'dc01'), ('[::1]:4455', "'::1'")]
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


if __name__ == '__main__':
	unittest.main()
