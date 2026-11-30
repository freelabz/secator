import shlex
import shutil
import tempfile
import unittest
from pathlib import Path

from secator.config import CONFIG
from secator.output_types import Warning
from secator.tasks.nmap import nmap

TARGET = '192.0.2.1'


class TestOutputPathConfine(unittest.TestCase):

	def setUp(self):
		self.reports_dir = Path(CONFIG.dirs.reports).resolve()
		self.inside = Path(tempfile.mkdtemp(dir=self.reports_dir)).resolve()
		self.outside = Path(tempfile.mkdtemp()).resolve()
		self.addCleanup(shutil.rmtree, self.inside, ignore_errors=True)
		self.addCleanup(shutil.rmtree, self.outside, ignore_errors=True)

	def _disable_local_file_access(self):
		original = CONFIG.security.allow_local_file_access
		CONFIG.security.allow_local_file_access = False
		self.addCleanup(setattr, CONFIG.security, 'allow_local_file_access', original)

	def _xml_path(self, task):
		args = shlex.split(task.cmd)
		return args[args.index('-oX') + 1]

	def test_output_path_kept_by_default(self):
		output_path = str(self.outside / 'out.xml')
		task = nmap(TARGET, output_path=output_path, sync=True)
		self.assertEqual(self._xml_path(task), output_path)

	def test_output_path_outside_reports_dir_replaced_by_default_location(self):
		self._disable_local_file_access()
		task = nmap(TARGET, output_path=str(self.outside / 'out.xml'), sync=True)
		xml_path = self._xml_path(task)
		self.assertEqual(xml_path, f'{task.reports_folder}/.outputs/{task.fqn}.xml')
		self.assertIn(self.reports_dir, Path(xml_path).resolve().parents)
		self.assertTrue(any(isinstance(r, Warning) and 'output path' in r.message for r in task.results))

	def test_output_path_inside_reports_dir_kept(self):
		self._disable_local_file_access()
		output_path = str(self.inside / 'out.xml')
		task = nmap(TARGET, output_path=output_path, sync=True)
		self.assertEqual(self._xml_path(task), output_path)

	def test_reports_folder_kept_by_default(self):
		task = nmap(TARGET, reports_folder=str(self.outside), sync=True)
		self.assertEqual(task.reports_folder, str(self.outside))

	def test_reports_folder_outside_reports_dir_ignored(self):
		self._disable_local_file_access()
		task = nmap(TARGET, reports_folder=str(self.outside), sync=True)
		self.assertNotEqual(Path(task.reports_folder), self.outside)
		self.assertIn(self.reports_dir, Path(task.reports_folder).parents)

	def test_reports_folder_inside_reports_dir_kept(self):
		self._disable_local_file_access()
		task = nmap(TARGET, reports_folder=str(self.inside), sync=True)
		self.assertEqual(task.reports_folder, str(self.inside))


if __name__ == '__main__':
	unittest.main()
