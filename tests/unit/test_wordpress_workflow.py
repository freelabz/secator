"""The wordpress workflow picks its WordPress scanners with the `scanners` option."""
import unittest

from secator.template import TemplateLoader


class TestWordpressScanners(unittest.TestCase):

	def _tasks(self, run_opts):
		from secator.runners import Workflow
		runner = Workflow(TemplateLoader(name='workflow/wordpress'), inputs=['example.com'], run_opts=run_opts)
		runner.build_celery_workflow()
		return {info['name'] for info in runner.celery_ids_map.values()}

	def test_default_runs_every_scanner(self):
		tasks = self._tasks({})
		self.assertTrue({'httpx', 'wpscan', 'wpprobe', 'nuclei'} <= tasks)

	def test_scanners_option(self):
		tasks = self._tasks({'scanners': ['wpprobe']})
		self.assertNotIn('wpscan', tasks)
		self.assertTrue({'httpx', 'wpprobe', 'nuclei'} <= tasks)
		self.assertNotIn('wpprobe', self._tasks({'wordpress_scanners': ['wpscan']}))


if __name__ == '__main__':
	unittest.main()
