import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from secator.config import CONFIG
from secator.output_types import Info, Warning
from secator.tasks.gitleaks import gitleaks
from secator.tasks.trufflehog import trufflehog


def _set_local_file_access(test, value):
	original = CONFIG.security.allow_local_file_access
	CONFIG.security.allow_local_file_access = value
	test.addCleanup(setattr, CONFIG.security, 'allow_local_file_access', original)


def _reports_dir():
	path = Path(tempfile.mkdtemp(dir=CONFIG.dirs.reports))
	(path / '.inputs').mkdir()
	return path


class TestTrufflehogGcsDownload(unittest.TestCase):

	def setUp(self):
		self.reports = _reports_dir()
		self.addCleanup(shutil.rmtree, self.reports, ignore_errors=True)
		self.download_blob = mock.MagicMock()
		fake_gcs = types.ModuleType('secator.hooks.gcs')
		fake_gcs.download_blob = self.download_blob
		patches = [
			mock.patch.dict(sys.modules, {'secator.hooks.gcs': fake_gcs}),
			mock.patch.dict('secator.tasks.trufflehog.ADDONS_ENABLED', {'gcs': True}),
		]
		for patch in patches:
			patch.start()
			self.addCleanup(patch.stop)

	def test_object_downloaded_inside_inputs_folder(self):
		task = trufflehog('gs://example-bucket/a/b.txt', reports_folder=str(self.reports))
		inputs_folder = (self.reports / '.inputs').resolve()
		self.download_blob.assert_called_once_with('example-bucket', 'a/b.txt', str(inputs_folder / 'a' / 'b.txt'))
		self.assertTrue((inputs_folder / 'a').is_dir())
		self.assertEqual(task.inputs, [str(inputs_folder)])

	def test_object_name_outside_inputs_folder_is_skipped(self):
		task = trufflehog('gs://example-bucket/a/../../x.txt', reports_folder=str(self.reports))
		self.download_blob.assert_not_called()
		self.assertEqual(task.inputs, [])
		warnings = [r for r in task.results if isinstance(r, Warning)]
		self.assertEqual(len(warnings), 1)
		self.assertIn('gs://example-bucket/a/../../x.txt', warnings[0].message)

	def test_downloaded_objects_kept_when_local_file_access_disabled(self):
		_set_local_file_access(self, False)
		task = trufflehog('gs://example-bucket/b.txt', reports_folder=str(self.reports))
		self.assertEqual(task.inputs, [str((self.reports / '.inputs').resolve())])


class TestLocalPathInputs(unittest.TestCase):

	def setUp(self):
		self.reports = _reports_dir()
		self.other = Path(tempfile.mkdtemp())
		self.addCleanup(shutil.rmtree, self.reports, ignore_errors=True)
		self.addCleanup(shutil.rmtree, self.other, ignore_errors=True)
		self.inside = self.reports / '.inputs' / 'repo'
		self.inside.mkdir()

	def _skipped(self, task):
		return [r for r in task.results if isinstance(r, Info) and 'allow_local_file_access' in r.message]

	def test_paths_allowed_by_default(self):
		_set_local_file_access(self, True)
		for task_cls in [gitleaks, trufflehog]:
			for path in [str(self.other), str(self.inside)]:
				task = task_cls(path, reports_folder=str(self.reports))
				self.assertEqual(task.inputs, [path])

	def test_paths_outside_reports_folder_skipped_when_disabled(self):
		_set_local_file_access(self, False)
		for task_cls in [gitleaks, trufflehog]:
			task = task_cls(str(self.other), reports_folder=str(self.reports))
			self.assertEqual(task.inputs, [])
			self.assertEqual(len(self._skipped(task)), 1)
			task = task_cls(str(self.inside), reports_folder=str(self.reports))
			self.assertEqual(task.inputs, [str(self.inside)])
			self.assertEqual(self._skipped(task), [])

	def test_sibling_folder_with_same_prefix_is_skipped_when_disabled(self):
		sibling = Path(f'{self.reports}_other')
		sibling.mkdir()
		self.addCleanup(shutil.rmtree, sibling, ignore_errors=True)
		_set_local_file_access(self, False)
		task = gitleaks(str(sibling), reports_folder=str(self.reports))
		self.assertEqual(task.inputs, [])

	def test_long_path_outside_reports_folder_skipped_when_disabled(self):
		long_dir = self.other
		while len(str(long_dir)) < 260:
			long_dir = long_dir / ('d' * 50)
		long_dir.mkdir(parents=True)
		_set_local_file_access(self, False)
		task = trufflehog(str(long_dir), reports_folder=str(self.reports))
		self.assertEqual(task.inputs, [])

	def test_non_path_targets_unaffected_when_disabled(self):
		_set_local_file_access(self, False)
		task = trufflehog('https://example.com/repo', reports_folder=str(self.reports))
		self.assertEqual(task.inputs, ['https://example.com/repo'])


if __name__ == '__main__':
	unittest.main()
