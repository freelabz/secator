"""SourceInstaller retries `go install` on transient network errors, and only then."""
import unittest
from unittest import mock

from secator.installer import InstallerStatus, SourceInstaller

GO_CMD = 'go install -v github.com/example/tool/cmd/tool@v1.0.0'
SUMDB_ERROR = (
	'go: github.com/example/tool@v1.0.0: verifying module: reading '
	'https://sum.golang.org/lookup/github.com/example/tool@v1.0.0: stream error: stream ID 1; INTERNAL_ERROR'
)


def _ret(code, output=''):
	return mock.Mock(return_code=code, output=output)


@mock.patch('secator.installer.time.sleep')
@mock.patch('secator.installer.PackageInstaller.install')
@mock.patch('secator.installer.get_distro_config')
@mock.patch('secator.installer.CONFIG')
@mock.patch('secator.installer.Command.execute')
class TestGoInstallRetry(unittest.TestCase):

	def _install(self, cmd, results, mock_exec, mock_config, mock_distro, mock_pkg, mock_sleep):
		mock_config.cli.github_token = ''
		mock_distro.return_value.pm_name = 'apt'
		mock_pkg.return_value.is_ok.return_value = True
		mock_exec.side_effect = results
		status = SourceInstaller.install(cmd)
		return status, mock_exec, mock_sleep

	def test_retries_on_network_error_then_succeeds(self, *mocks):
		status, mock_exec, mock_sleep = self._install(GO_CMD, [_ret(1, SUMDB_ERROR), _ret(0)], *mocks)
		self.assertEqual(status, InstallerStatus.SUCCESS)
		self.assertEqual(mock_exec.call_count, 2)
		mock_sleep.assert_called_once()

	def test_gives_up_after_three_attempts(self, *mocks):
		status, mock_exec, _ = self._install(GO_CMD, [_ret(1, SUMDB_ERROR)] * 3, *mocks)
		self.assertEqual(status, InstallerStatus.INSTALL_FAILED)
		self.assertEqual(mock_exec.call_count, 3)

	def test_no_retry_on_build_error(self, *mocks):
		status, mock_exec, mock_sleep = self._install(GO_CMD, [_ret(1, 'main.go:3:2: undefined: foo')], *mocks)
		self.assertEqual(status, InstallerStatus.INSTALL_FAILED)
		self.assertEqual(mock_exec.call_count, 1)
		mock_sleep.assert_not_called()

	def test_no_retry_for_non_go_commands(self, *mocks):
		cmd = 'cargo install --git https://github.com/example/tool --tag v1.0.0 tool'
		status, mock_exec, _ = self._install(cmd, [_ret(1, 'stream error')], *mocks)
		self.assertEqual(status, InstallerStatus.INSTALL_FAILED)
		self.assertEqual(mock_exec.call_count, 1)
